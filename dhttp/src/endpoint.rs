//! Named HTTP/3 endpoints and request handling.
use crate::{Body, BoxError, Error, Result, network::DhttpNetwork, normalize_name};
use bytes::Bytes;
use dhttp_identity::name::DhttpName;
use h3x::{ReadRequest, WndBuf, WriteResponse};
use http_body_util::BodyExt;
use qconn::Scopes;
use qrecovery::send::CancelStream;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{io, path::Path, sync::Arc};
use tokio::{fs, io::AsyncReadExt};
use tower::ServiceExt;
use tower_service::Service;

mod request;
pub use request::{Empty, Request, RequestWriter};

/// Anonymous outbound HTTP/3 requests. The server's identity is still verified.
/// Request methods match [`Endpoint`], without local credentials or listening.
///
/// ```no_run
/// # async fn example(uri: dhttp::Uri) -> dhttp::Result<()> {
/// let response = dhttp::Anonymous.get(uri).await?;
/// # Ok(())
/// # }
/// ```
///
/// ```compile_fail,E0599
/// dhttp::Anonymous.listen(Default::default(), ());
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct Anonymous;

impl Anonymous {
    pub fn get(&self, uri: http::Uri) -> Request<Empty> {
        empty_request(None, http::Method::GET, uri)
    }
    pub fn head(&self, uri: http::Uri) -> Request<Empty> {
        empty_request(None, http::Method::HEAD, uri)
    }
    pub fn post(&self, uri: http::Uri) -> Request<WndBuf> {
        self.request(http::Method::POST, uri)
    }
    pub fn put(&self, uri: http::Uri) -> Request<WndBuf> {
        self.request(http::Method::PUT, uri)
    }
    pub fn patch(&self, uri: http::Uri) -> Request<WndBuf> {
        self.request(http::Method::PATCH, uri)
    }
    pub fn delete(&self, uri: http::Uri) -> Request<Empty> {
        empty_request(None, http::Method::DELETE, uri)
    }
    pub fn options(&self, uri: http::Uri) -> Request<Empty> {
        empty_request(None, http::Method::OPTIONS, uri)
    }
    /// Open a streaming request. Await it for a RequestWriter and a response future.
    /// Call AsyncWriteExt::shutdown() on the returned writer to end the request body.
    pub fn request(&self, method: http::Method, uri: http::Uri) -> Request<WndBuf> {
        empty_request(None, method, uri).body(WndBuf::new(request::REQUEST_WINDOW_BYTES))
    }
    /// Use a standard request with `Empty` or `WndBuf` without local credentials.
    pub fn from_request<B>(&self, request: http::Request<B>) -> Request<B> {
        Request::new(request)
    }
}

fn empty_request(
    endpoint: Option<Endpoint>,
    method: http::Method,
    uri: http::Uri,
) -> Request<Empty> {
    let mut message = http::Request::new(Empty::new());
    *message.method_mut() = method;
    *message.uri_mut() = uri;
    Request {
        endpoint,
        message,
        expected_remote_owner_hash: None,
    }
}

/// A named HTTP/3 endpoint with local QUIC credentials for requests and listening.
///
/// ```compile_fail
/// let endpoint = dhttp::Endpoint::new(None);
/// ```
#[derive(Clone)]
pub struct Endpoint {
    pub(crate) identity: Arc<qbase::endpoint::Endpoint>,
}

impl Endpoint {
    /// Create a named endpoint from prepared local QUIC credentials.
    pub fn new(identity: Arc<qbase::endpoint::Endpoint>) -> Self {
        Self { identity }
    }

    /// Load a provisioned identity from DHTTP_HOME, defaulting to ~/.dhttp.
    pub async fn load(name: impl AsRef<str>) -> Result<Self> {
        let name = normalize_name(name.as_ref()).ok_or_else(|| Error::InvalidName {
            name: name.as_ref().to_owned(),
        })?;
        let home = std::env::var_os("DHTTP_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| dirs::home_dir().map(|home| home.join(".dhttp")))
            .ok_or_else(|| Error::HomeUnavailable {
                message: "cannot locate user home directory".into(),
            })?;
        let dir = home.join(
            name.strip_suffix(DhttpName::SUFFIX)
                .expect("normalized name has a suffix"),
        );
        Self::load_credentials(&name, &dir).await
    }

    /// Load a certificate chain, private key and OCSP staple from an explicit identity directory.
    pub async fn load_from(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(normalize_name)
            .ok_or_else(|| Error::InvalidName {
                name: path.display().to_string(),
            })?;
        Self::load_credentials(&name, path).await
    }

    async fn load_credentials(name: &str, path: &Path) -> Result<Self> {
        let ssl = path.join("ssl");
        let cert = ssl.join("fullchain.crt");
        let pem = fs::read(&cert).await.map_err(|e| file_error(&cert, e))?;
        let chain = CertificateDer::pem_slice_iter(&pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| file_error(&cert, e))?;
        if chain.is_empty() {
            return Err(file_error(
                &cert,
                io::Error::new(io::ErrorKind::InvalidData, "empty certificate chain"),
            ));
        }
        let key = read_key(&ssl.join("privkey.pem")).await?;
        let staple = ssl.join("stapling.ocsp");
        let ocsp = fs::read(&staple)
            .await
            .map_err(|e| file_error(&staple, e))?;
        if ocsp.is_empty() {
            return Err(file_error(
                &staple,
                io::Error::new(io::ErrorKind::InvalidData, "empty OCSP staple"),
            ));
        }
        let identity =
            qbase::endpoint::Endpoint::new(name, chain, key, ocsp).map_err(|source| {
                Error::Credentials {
                    source: Arc::new(source),
                }
            })?;
        Ok(Self::new(identity))
    }

    /// The local identity's name.
    pub fn name(&self) -> &str {
        self.identity.name()
    }
    /// Build a signing authority from the same immutable credentials used by QUIC.
    pub fn local_authority(&self) -> Result<qtls::LocalAuthority> {
        let identity = &self.identity;
        qtls::LocalAuthority::from_signing_key(
            identity.name().into(),
            identity.cert_chain().to_vec(),
            identity.signing_key().clone(),
            identity.ocsp().to_vec(),
        )
        .map_err(|error| std::io::Error::other(error).into())
    }
    pub fn get(&self, uri: http::Uri) -> Request<Empty> {
        self.empty_request(http::Method::GET, uri)
    }
    pub fn head(&self, uri: http::Uri) -> Request<Empty> {
        self.empty_request(http::Method::HEAD, uri)
    }
    pub fn post(&self, uri: http::Uri) -> Request<WndBuf> {
        self.request(http::Method::POST, uri)
    }
    pub fn put(&self, uri: http::Uri) -> Request<WndBuf> {
        self.request(http::Method::PUT, uri)
    }
    pub fn patch(&self, uri: http::Uri) -> Request<WndBuf> {
        self.request(http::Method::PATCH, uri)
    }
    pub fn delete(&self, uri: http::Uri) -> Request<Empty> {
        self.empty_request(http::Method::DELETE, uri)
    }
    pub fn options(&self, uri: http::Uri) -> Request<Empty> {
        self.empty_request(http::Method::OPTIONS, uri)
    }
    /// Open a streaming request. Await it for a RequestWriter and a response future.
    /// Call AsyncWriteExt::shutdown() on the returned writer to end the request body.
    pub fn request(&self, method: http::Method, uri: http::Uri) -> Request<WndBuf> {
        self.empty_request(method, uri)
            .body(WndBuf::new(request::REQUEST_WINDOW_BYTES))
    }

    fn empty_request(&self, method: http::Method, uri: http::Uri) -> Request<Empty> {
        empty_request(Some(self.clone()), method, uri)
    }
    /// Bind a standard request with `Empty` or `WndBuf` to this endpoint.
    pub fn from_request<B>(&self, request: http::Request<B>) -> Request<B> {
        Request::bound(self.clone(), request)
    }

    /// Register the service, then return its lifetime. Dropping it unregisters the name.
    pub async fn listen<S, B>(&self, scopes: Scopes, service: S) -> Result<crate::ListenFuture>
    where
        S: tower_service::Service<http::Request<Body>, Response = http::Response<B>>
            + Clone
            + Send
            + 'static,
        S::Future: Send + 'static,
        S::Error: Into<BoxError>,
        B: http_body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        let network = DhttpNetwork::global()?;
        let service = service
            .map_err(Into::into)
            .map_response(|response| response.map(|body| body.map_err(Into::into).boxed_unsync()))
            .boxed_clone();
        network.listen(self, scopes, service).await
    }
}

fn file_error(path: &Path, source: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::Home {
        path: path.to_owned(),
        source: Arc::new(source),
    }
}

async fn read_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let mut file = fs::File::open(path)
        .await
        .map_err(|e| file_error(path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = file.metadata().await.map_err(|e| file_error(path, e))?;
        if metadata.permissions().mode() & 0o777 != 0o400 {
            return Err(file_error(
                path,
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "private key must have mode 0400",
                ),
            ));
        }
    }
    let mut pem = Vec::new();
    file.read_to_end(&mut pem)
        .await
        .map_err(|e| file_error(path, e))?;
    PrivateKeyDer::from_pem_slice(&pem).map_err(|e| file_error(path, e))
}

pub(crate) async fn handle_request<W, R>(
    app: crate::network::BoxService,
    writer: W,
    reader: R,
    qpack: h3x::ArcQpack,
    handshake: Arc<qtls::HandshakeSummary>,
) -> Result<()>
where
    W: WriteResponse + CancelStream,
    R: ReadRequest,
{
    // Application failures have no response to encode, so end our write direction.
    let writer = scopeguard::guard(writer, |mut writer| {
        writer.cancel(h3x::ErrorCode::RequestCancelled.as_u64());
    });
    let mut request = reader.read_request(qpack.clone()).await?;
    let method = request.method().clone();
    let uri = handshake.local.as_ref().and_then(|local| {
        let uri =
            crate::uri::expand_uri_with_base(Some(local.name()), request.uri().clone()).ok()?;
        let authority = uri.authority()?;
        (!authority.as_str().contains('@')
            && authority
                .host()
                .strip_suffix('.')
                .unwrap_or(authority.host())
                .eq_ignore_ascii_case(local.name()))
        .then_some(uri)
    });
    let Some(uri) = uri else {
        drop(request);
        let mut response = http::Response::new(Body::default());
        *response.status_mut() = http::StatusCode::MISDIRECTED_REQUEST;
        return scopeguard::ScopeGuard::into_inner(writer)
            .write_response(response, method, qpack)
            .await
            .map_err(Error::from);
    };
    *request.uri_mut() = uri;
    request.extensions_mut().insert((*handshake).clone());
    let mut app = app;
    futures::future::poll_fn(|cx| app.poll_ready(cx)).await?;
    let response = app.call(request).await?;
    match scopeguard::ScopeGuard::into_inner(writer)
        .write_response(response, method, qpack)
        .await
    {
        // A peer declining the remaining response does not fail the service call.
        Err(h3x::Error::Stream(detail)) if detail.code == h3x::ErrorCode::NoError => Ok(()),
        result => result.map_err(Error::from),
    }
}

#[cfg(test)]
#[path = "../tests/unit/endpoint.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/support/endpoint.rs"]
pub(crate) mod test_support;
