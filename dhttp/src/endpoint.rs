use std::{
    collections::HashMap,
    io,
    path::Path,
    sync::{Arc, OnceLock, RwLock, RwLockReadGuard},
};

use derive_more::{Deref, DerefMut};
use dquic::{
    ArcQuicEndpoint, CertificateDer, PrivateKeyDer,
    ddns::DhttpNameExt,
    qtls::{self, PemObject, UnixTime},
};
use h3x::H3Connection;
use http::uri::Scheme;
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt},
};

use crate::{
    ClientAction, Endpoint, EndpointExt, Error, H3ErrorCode, LocalAuthority, Method, Read,
    RemoteAuthority, Request, Response, Result, Scopes, ServerAction, Settings, StatusCode, Uri,
    Write, network,
    pool::{H3Conn, POOLS, Pool},
    router::Router,
    shortcut,
};

pub fn normalize(input: &str) -> Option<String> {
    let mut name = input
        .strip_suffix('~')
        .unwrap_or(input)
        .to_ascii_lowercase();
    if !name.ends_with(".dhttp.net") {
        name.push_str(".dhttp.net");
    }
    name.as_str().is_dhttp_name().then_some(name)
}

/// Load a profile from an explicit directory named after its endpoint.
pub async fn load_from(dir: &Path) -> Result<Arc<Endpoint>> {
    let name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(normalize)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid endpoint directory"))?;
    load_credentials(&name, dir).await
}

async fn load_credentials(name: &str, dir: &Path) -> Result<Arc<Endpoint>> {
    network::ensure_roots()?;
    let ssl = dir.join("ssl");
    let cert = ssl.join("fullchain.crt");
    let key = ssl.join("privkey.pem");
    let staple = ssl.join("stapling.ocsp");
    let invalid = |path: &Path, error: &dyn std::fmt::Display| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {error}", path.display()),
        )
    };
    let chain = CertificateDer::pem_slice_iter(&fs::read(&cert).await?)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| invalid(&cert, &e))?;
    let mut file = fs::File::open(&key).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file.metadata().await?.permissions().mode() & 0o777 != 0o400 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} must have mode 0400", key.display()),
            )
            .into());
        }
    }
    let mut pem = Vec::new();
    file.read_to_end(&mut pem).await?;
    let key = dquic::load_private_key(
        PrivateKeyDer::from_pem_slice(&pem).map_err(|e| invalid(&key, &e))?,
    )
    .map_err(|e| invalid(&key, &e))?;
    let ocsp = fs::read(&staple).await?;
    LocalAuthority::from_signing_key(name.into(), chain.clone(), key.clone(), ocsp.clone())?;
    qtls::validate_ocsp(&ocsp, &chain, UnixTime::now()).map_err(|e| invalid(&staple, &e))?;
    Ok(Endpoint::new(name, chain, key, ocsp))
}

#[derive(Deref, DerefMut)]
struct H3Endpoint {
    #[deref]
    #[deref_mut]
    endpoint: ArcQuicEndpoint,
    settings: Settings,
    router: Router,
}

/// Shared HTTP/3 configuration and routes for one local identity.
#[derive(Clone)]
pub struct ArcH3Endpoint(Arc<RwLock<H3Endpoint>>);

/// Named endpoints share a registration until dismissal. None selects the anonymous client.
pub struct H3EndpointRegistry(RwLock<HashMap<Option<String>, ArcH3Endpoint>>);

impl H3EndpointRegistry {
    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<H3EndpointRegistry> = OnceLock::new();
        GLOBAL.get_or_init(|| Self(RwLock::new(HashMap::new())))
    }

    pub fn get(&self, name: Option<&str>) -> Option<ArcH3Endpoint> {
        self.0
            .read()
            .unwrap()
            .get(&name.map(str::to_ascii_lowercase))
            .cloned()
    }

    fn get_or_insert(&self, identity: Option<Arc<Endpoint>>) -> ArcH3Endpoint {
        let key = identity.as_ref().map(|ep| ep.name().to_ascii_lowercase());
        if let Some(endpoint) = self.0.read().unwrap().get(&key) {
            return endpoint.clone();
        }
        self.0
            .write()
            .unwrap()
            .entry(key)
            .or_insert_with(|| {
                ArcH3Endpoint(Arc::new(RwLock::new(H3Endpoint {
                    endpoint: ArcQuicEndpoint::from(identity),
                    settings: Settings::default(),
                    router: Router::default(),
                })))
            })
            .clone()
    }

    pub(crate) fn clear(&self) {
        let endpoints: Vec<_> = self.0.read().unwrap().values().cloned().collect();
        for endpoint in endpoints {
            endpoint.dismiss();
        }
    }
}

impl From<Arc<Endpoint>> for ArcH3Endpoint {
    fn from(identity: Arc<Endpoint>) -> Self {
        H3EndpointRegistry::global().get_or_insert(Some(identity))
    }
}

impl ArcH3Endpoint {
    pub fn anonymous() -> Self {
        H3EndpointRegistry::global().get_or_insert(None)
    }

    pub fn scopes(&self) -> Option<Scopes> {
        self.0.read().unwrap().scopes()
    }

    /// Applies to the next connections in both directions.
    pub fn set_settings(&self, settings: Settings) {
        self.0.write().unwrap().settings = settings;
    }

    pub fn dismiss(self) {
        let key = self
            .0
            .read()
            .unwrap()
            .name()
            .map(|name| name.to_ascii_lowercase());
        let router = {
            let mut endpoints = H3EndpointRegistry::global().0.write().unwrap();
            if !endpoints
                .get(&key)
                .is_some_and(|ep| Arc::ptr_eq(&ep.0, &self.0))
            {
                return;
            }
            endpoints.remove(&key);
            let mut endpoint = self.0.write().unwrap();
            endpoint.endpoint.clone().dismiss();
            POOLS
                .lock()
                .unwrap()
                .retain(|local, _| match (local, &key) {
                    (None, None) => false,
                    (Some(local), Some(name)) => !local.name().eq_ignore_ascii_case(name),
                    _ => true,
                });
            endpoint.router.close()
        };
        // Handler destructors may call back into the registry.
        drop(router);
    }

    fn registered(&self) -> Result<RwLockReadGuard<'_, H3Endpoint>> {
        let endpoint = self.0.read().unwrap();
        if endpoint.router.closed.try_get().is_some() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "endpoint dismissed").into());
        }
        Ok(endpoint)
    }

    pub fn listen(&self, scopes: impl Into<Scopes>) -> Result<()> {
        network::running()?;
        let owner = Arc::downgrade(&self.0);
        let quic_endpoint = self.registered()?.endpoint.clone();
        quic_endpoint.listen(scopes, move |(remote, local, quic)| {
            let Some(inner) = owner.upgrade() else {
                return drop(quic.close(H3ErrorCode::NoError.into(), "endpoint dismissed"));
            };
            let endpoint = ArcH3Endpoint(inner);
            let Ok(registered) = endpoint.registered() else {
                return drop(quic.close(H3ErrorCode::NoError.into(), "endpoint dismissed"));
            };
            let settings = registered.settings.clone();
            let h3 = match &remote {
                Some(peer) => {
                    let Ok(pool) = Pool::for_local(Some(local.clone())) else {
                        return drop(quic.close(H3ErrorCode::NoError.into(), "dhttp shutdown"));
                    };
                    pool.add(
                        &peer.name().to_ascii_lowercase(),
                        quic.clone(),
                        peer.clone(),
                        settings,
                    )
                }
                None => H3Connection::new(quic.clone(), local.name(), settings),
            };
            drop(registered);
            match h3 {
                Ok(h3) => endpoint.serve(h3, local, remote),
                Err(error) => drop(quic.close(error.code.into(), &error.reason)),
            }
        })?;
        Ok(())
    }

    fn serve(&self, h3: H3Conn, local: LocalAuthority, remote: Option<RemoteAuthority>) {
        let owner = Arc::downgrade(&self.0);
        let closed = self.0.read().unwrap().router.closed.clone();
        tokio::spawn(async move {
            let serving = h3.listen(|req, mut res| async {
                let uri = req.uri()?;
                if uri.scheme_str() != Some("https")
                    || !uri.host().is_some_and(|host| host.equal(local.name()))
                {
                    res.set_status(StatusCode::MISDIRECTED_REQUEST);
                    res.shutdown().await?;
                    return Ok(());
                }
                let rejected = || H3ErrorCode::RequestRejected.stream("endpoint dismissed");
                let handle = {
                    let endpoint = ArcH3Endpoint(owner.upgrade().ok_or_else(rejected)?);
                    let registered = endpoint.registered().map_err(|_| rejected())?;
                    registered.router.get(&req.method()?, uri.path())
                };
                let Some(handle) = handle else {
                    res.set_status(StatusCode::NOT_FOUND);
                    res.shutdown().await?;
                    return Ok(());
                };
                if let Some(peer) = &remote {
                    req.insert_extension(peer.clone())?;
                }
                res.insert_extension(local.clone())?;
                handle(req, res).await
            });
            tokio::pin!(serving);
            tokio::select! {
                result = &mut serving => result,
                _ = closed => {
                    // Stop the peer opening new streams, but keep polling in-flight handlers.
                    h3.goaway().await?;
                    serving.await
                }
            }
        });
    }
}

impl EndpointExt for Endpoint {
    async fn load(name: &str) -> Result<Arc<Self>> {
        let name = normalize(name)
            .ok_or_else(|| Error::InvalidRequest("invalid endpoint name".into()))?;
        load_credentials(&name, &shortcut::profile_dir(&name)?).await
    }

    async fn listen(self: &Arc<Self>, scopes: impl Into<Scopes> + Send) -> Result<()> {
        ArcH3Endpoint::from(self.clone()).listen(scopes)
    }
}

impl ServerAction for Arc<Endpoint> {
    fn route<F, Fut>(&self, method: Method, api: &str, handle: F) -> Result<()>
    where
        F: Fn(Request<Read>, Response<Write>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = h3x::Result<()>> + Send + 'static,
    {
        if !api
            .parse::<http::uri::PathAndQuery>()
            .is_ok_and(|path| path.path() == api)
        {
            return Err(Error::InvalidRequest(
                "expected a route path without a query".into(),
            ));
        }
        let endpoint = ArcH3Endpoint::from(self.clone());
        let previous = endpoint.0.write().unwrap().router.insert(
            method,
            api,
            Arc::new(move |req, res| Box::pin(handle(req, res))),
        );
        drop(previous);
        Ok(())
    }

    fn fallback<F, Fut>(&self, handle: F) -> Result<()>
    where
        F: Fn(Request<Read>, Response<Write>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = h3x::Result<()>> + Send + 'static,
    {
        let endpoint = ArcH3Endpoint::from(self.clone());
        let previous = endpoint
            .0
            .write()
            .unwrap()
            .router
            .fallback
            .replace(Arc::new(move |req, res| Box::pin(handle(req, res))));
        drop(previous);
        Ok(())
    }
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
            h if h.ends_with('~') => normalize(h).ok_or_else(invalid)?,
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

        network::running()?;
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
            let pool = Pool::for_local(local.clone()).inspect_err(|_| {
                drop(
                    quic.clone()
                        .close(H3ErrorCode::NoError.into(), "dhttp shutdown"),
                );
            })?;
            let h3 = pool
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
