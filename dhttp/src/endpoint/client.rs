use std::sync::Arc;

use dquic::ddns::DhttpNameExt;
use http::uri::Scheme;

use super::ArcH3Endpoint;
use crate::{
    Endpoint, Error, H3ErrorCode, Method, Read, Request, Response, Result, Uri, Write, pool::Pool,
};

macro_rules! client_method {
    ($name:ident, $method:ident) => {
        fn $name(
            &self,
            url: impl TryInto<Uri> + Send,
        ) -> impl Future<Output = Result<(Request<Write>, Response<Read>)>> + Send {
            self.execute(Method::$method, url)
        }
    };
}

/// Open request streams. Write, flush or shut down the request to send headers.
pub trait ClientAction {
    fn execute(
        &self,
        method: Method,
        url: impl TryInto<Uri> + Send,
    ) -> impl Future<Output = Result<(Request<Write>, Response<Read>)>> + Send;

    client_method!(get, GET);
    client_method!(head, HEAD);
    client_method!(put, PUT);
    client_method!(post, POST);
    client_method!(delete, DELETE);
    client_method!(patch, PATCH);
    client_method!(options, OPTIONS);
    client_method!(trace, TRACE);
    client_method!(query, QUERY);
}

impl ClientAction for Arc<Endpoint> {
    async fn execute(
        &self,
        method: Method,
        url: impl TryInto<Uri> + Send,
    ) -> Result<(Request<Write>, Response<Read>)> {
        ArcH3Endpoint::from(self.clone()).execute(method, url).await
    }
}

impl ClientAction for ArcH3Endpoint {
    async fn execute(
        &self,
        method: Method,
        uri: impl TryInto<Uri> + Send,
    ) -> Result<(Request<Write>, Response<Read>)> {
        let endpoint = self.0.read().unwrap().endpoint.clone();
        let name = endpoint.name();
        let invalid =
            || Error::InvalidRequest("expected an HTTPS URI with a valid authority".into());
        let uri = uri.try_into().map_err(|_| invalid())?;
        let authority = uri.authority().ok_or_else(invalid)?;
        if authority.as_str().contains('@') || authority.host().is_empty() {
            return Err(invalid());
        }
        let (host, suffix) = authority.as_str().split_by_colon();
        let host = match host {
            "~" => name.as_deref().ok_or_else(invalid)?.to_ascii_lowercase(),
            h if h.ends_with('~') => h.full_name().ok_or_else(invalid)?,
            _ if authority.host().starts_with('[') => authority.host().to_ascii_lowercase(),
            h => h.to_ascii_lowercase(),
        };
        let is_dhttp = host.as_str().is_dhttp_name();
        if !matches!(uri.scheme_str(), Some("https"))
            && !(is_dhttp && uri.scheme_str() == Some("dhttp"))
        {
            return Err(invalid());
        }
        if suffix.is_none() && authority.as_str().len() != authority.host().len() {
            return Err(invalid());
        }
        let target = match suffix.map(|s| s.inner()) {
            Some(n) if !is_dhttp && !(1..=65535).contains(&n) => return Err(invalid()),
            Some(n) if is_dhttp || n != 443 => format!("{host}:{n}"),
            _ => host,
        };

        let cached = {
            let _registered = self.registered()?;
            Pool::lookup(name.as_deref(), &target)
        };
        let (local, remote, h3) = if let Some(connection) = cached {
            connection
        } else {
            let (local, remote, quic) = endpoint.connect(target.clone()).await?;
            let registered = self.registered().inspect_err(|_| {
                drop(
                    quic.clone()
                        .close(H3ErrorCode::NoError.into(), "endpoint dismissed"),
                );
            })?;
            let h3 = Pool::for_local(local.clone())
                .add(
                    &target,
                    quic.clone(),
                    remote.clone(),
                    registered.settings.clone(),
                )
                .inspect_err(|e| drop(quic.clone().close(e.code.into(), &e.reason)))?;
            drop(registered);
            if let Some(local) = &local {
                self.serve(h3.clone(), local.clone(), Some(remote.clone()));
            }
            (local, remote, h3)
        };
        let mut parts = uri.into_parts();
        parts.scheme = Some(Scheme::HTTPS);
        parts.authority = Some(h3.authority().clone());
        let uri = Uri::from_parts(parts).map_err(|_| invalid())?;
        let (req, res) = match method {
            Method::GET => h3.get(uri).await?,
            _ => h3.execute(method, uri).await?,
        };
        if let Some(local) = local {
            req.insert_extension(local)?;
        }
        res.insert_extension(remote)?;
        Ok((req, res))
    }
}

pub async fn execute(
    method: Method,
    uri: impl TryInto<Uri> + Send,
) -> Result<(Request<Write>, Response<Read>)> {
    ArcH3Endpoint::anonymous().execute(method, uri).await
}

pub async fn get(uri: impl TryInto<Uri> + Send) -> Result<(Request<Write>, Response<Read>)> {
    execute(Method::GET, uri).await
}
