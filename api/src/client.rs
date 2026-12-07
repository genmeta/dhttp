use crate::{BodyReader, Error, ErrorCode, Result, UploadBody, lifecycle::Scope};
use dhttp_identity::name::DhttpName;
use http_body_util::BodyExt;
use qtls::{CertificateDer, PemObject, PrivateKeyDer};
use std::{
    future::Future,
    io,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::{
    fs,
    io::AsyncReadExt,
    sync::{RwLock, oneshot},
};

/// Shared SDK handle. Clones share ownership; separately loaded handles do not.
/// Closing one handle leaves the global network and other handles usable.
#[derive(Clone)]
pub struct Client {
    pub(crate) inner: Arc<ClientInner>,
}

pub(crate) struct ClientInner {
    pub endpoint: RwLock<dhttp::Endpoint>,
    pub scope: Scope,
    pub profile: Option<PathBuf>,
    pub control: tokio::sync::Mutex<()>,
}

impl Client {
    pub fn anonymous() -> Self {
        Self::new(dhttp::Endpoint::anonymous(), None)
    }

    pub async fn load(name: impl AsRef<str>) -> Result<Self> {
        let identity = load_identity(name.as_ref()).await?;
        Ok(Self::new(dhttp::Endpoint::from(identity), None))
    }

    pub async fn load_from(path: impl AsRef<Path>) -> Result<Self> {
        let path = std::path::absolute(path.as_ref())?;
        let identity = load_identity_from(&path).await?;
        Ok(Self::new(dhttp::Endpoint::from(identity), Some(path)))
    }

    pub fn from_endpoint(endpoint: dhttp::Endpoint) -> Self {
        Self::new(endpoint, None)
    }

    fn new(endpoint: dhttp::Endpoint, profile: Option<PathBuf>) -> Self {
        Self {
            inner: Arc::new(ClientInner {
                endpoint: RwLock::new(endpoint),
                scope: Scope::new(),
                profile,
                control: tokio::sync::Mutex::new(()),
            }),
        }
    }

    pub async fn name(&self) -> Option<String> {
        self.inner.endpoint.read().await.name().map(str::to_owned)
    }

    pub async fn local_authority(&self) -> Result<Option<dhttp::LocalAuthority>> {
        self.inner.scope.ensure_open()?;
        self.inner
            .endpoint
            .read()
            .await
            .local_authority()
            .map_err(Into::into)
    }

    /// Apply a successful OCSP replacement only to this SDK handle's clones.
    /// A failed reload leaves its previous endpoint intact.
    pub async fn reload(&self) -> Result<()> {
        let _control = self.inner.control.lock().await;
        self.inner.scope.ensure_open()?;
        let mut endpoint = self.inner.endpoint.write().await;
        let name = endpoint.name().ok_or_else(|| {
            Error::new(ErrorCode::Identity, "anonymous client has no credentials")
        })?;
        let replacement = match &self.inner.profile {
            Some(path) => load_identity_from(path).await?,
            None => load_identity(name).await?,
        };
        *endpoint = endpoint.replace_identity(replacement)?;
        Ok(())
    }

    /// Start connecting now and return a cancellable response future. Callers
    /// can immediately pump UploadWriter without pre-buffering the entire body.
    pub async fn request(
        &self,
        request: http::Request<Option<UploadBody>>,
        options: RequestOptions,
    ) -> Result<ResponseFuture> {
        let operation = self.inner.scope.register()?;
        let endpoint = self.inner.endpoint.read().await.clone();
        let (sender, response) = oneshot::channel();
        let state = operation.state.clone();
        let response_state = state.clone();
        tokio::spawn(async move {
            let deadline = options.timeout;
            let mut sender = Some(sender);
            let result = state
                .run(async {
                    let exchange = exchange(
                        endpoint,
                        request,
                        options,
                        operation.state.clone(),
                        &mut sender,
                    );
                    match deadline {
                        Some(timeout) => {
                            tokio::time::timeout(timeout, exchange).await.map_err(|_| {
                                Error::new(ErrorCode::DeadlineExceeded, "request deadline exceeded")
                            })?
                        }
                        None => exchange.await,
                    }
                })
                .await;
            if let Err(error) = result {
                state.fail(error.clone());
                if let Some(sender) = sender.take() {
                    let _ = sender.send(Err(error));
                }
            }
            drop(operation);
        });
        Ok(ResponseFuture {
            response,
            state: response_state,
            transferred: false,
        })
    }

    /// Cancel all owned exchanges and listeners, waiting until their tasks exit.
    /// There is no implicit request deadline and close cancels without draining.
    pub async fn close(&self) {
        let _control = self.inner.control.lock().await;
        self.inner.scope.close().await;
    }
}

/// SDK send policy. HTTP method, URI, headers, body and extensions remain in
/// the standard http::Request instead of a second message representation.
#[derive(Default)]
pub struct RequestOptions {
    pub expected_remote_owner_hash: Option<dhttp::OwnerHash>,
    /// Total exchange deadline, including upload and response consumption.
    /// None leaves duration under caller control.
    pub timeout: Option<Duration>,
}

/// A standard response. Verified RemoteAuthority remains in its extensions.
pub type ClientResponse = http::Response<BodyReader>;

/// Dropping before response headers cancels the entire exchange.
pub struct ResponseFuture {
    response: oneshot::Receiver<Result<ClientResponse>>,
    state: Arc<crate::lifecycle::OperationState>,
    transferred: bool,
}

impl ResponseFuture {
    /// A separate handle for AbortSignal/task cancellation adapters.
    pub fn cancellation(&self) -> Cancellation {
        Cancellation(self.state.clone())
    }
}

#[derive(Clone)]
pub struct Cancellation(Arc<crate::lifecycle::OperationState>);
impl Cancellation {
    pub fn cancel(&self) {
        self.0.fail(Error::cancelled());
    }
}

impl Future for ResponseFuture {
    type Output = Result<ClientResponse>;
    fn poll(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.get_mut();
        let result = std::task::ready!(Pin::new(&mut this.response).poll(cx));
        this.transferred = true;
        std::task::Poll::Ready(result.unwrap_or_else(|_| Err(this.state.error())))
    }
}

impl Drop for ResponseFuture {
    fn drop(&mut self) {
        if !self.transferred {
            self.state.fail(Error::cancelled());
        }
    }
}

async fn exchange(
    endpoint: dhttp::Endpoint,
    message: http::Request<Option<UploadBody>>,
    options: RequestOptions,
    state: Arc<crate::lifecycle::OperationState>,
    sender: &mut Option<oneshot::Sender<Result<ClientResponse>>>,
) -> Result<()> {
    crate::init().await?;
    let producer_state = state.clone();
    let mut message = message.map(|body| match body {
        Some(body) => http_body_util::Either::Left(body.map_err(move |error| {
            // Preserve the producer's SDK category before HTTP/3 turns it into a stream reset.
            producer_state.fail(error.clone());
            error
        })),
        None => http_body_util::Either::Right(http_body_util::Empty::<bytes::Bytes>::new()),
    });
    if let Some(owner) = options.expected_remote_owner_hash {
        message.extensions_mut().insert(owner);
    }
    let (upload, response) = endpoint.exchange(message).await?;
    let pumping = async { Ok(upload.await?) };
    let receiving = async move {
        let response = response.await?;
        let (parts, body) = response.into_parts();
        let (body, reading) = BodyReader::bridge(body, state.clone());
        let response = http::Response::from_parts(parts, body);
        sender
            .take()
            .expect("response headers sent once")
            .send(Ok(response))
            .map_err(|_| Error::cancelled())?;
        reading.await
    };
    // Response headers can arrive while upload is waiting on the language producer.
    // A failure in either direction drops the sibling future and its native handle.
    futures::try_join!(pumping, receiving)?;
    Ok(())
}

impl Default for Client {
    fn default() -> Self {
        Self::anonymous()
    }
}

async fn load_identity(name: &str) -> Result<Arc<qbase::endpoint::Endpoint>> {
    let canonical = dhttp::normalize_name(name).ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("invalid DHTTP name: {name}"),
        )
    })?;
    let home = dirs::home_dir()
        .ok_or_else(|| Error::new(ErrorCode::Identity, "cannot locate user home directory"))?;
    let dir = home.join(".dhttp").join(
        canonical
            .strip_suffix(DhttpName::SUFFIX)
            .expect("normalized name has a suffix"),
    );
    load_credentials(&canonical, &dir).await
}

async fn load_identity_from(path: &Path) -> Result<Arc<qbase::endpoint::Endpoint>> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(dhttp::normalize_name)
        .ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("invalid DHTTP name: {}", path.display()),
            )
        })?;
    load_credentials(&name, path).await
}

fn file_error(path: &Path, source: impl std::fmt::Display) -> Error {
    Error::new(ErrorCode::Identity, format!("{}: {source}", path.display()))
}

async fn load_credentials(name: &str, path: &Path) -> Result<Arc<qbase::endpoint::Endpoint>> {
    let ssl = path.join("ssl");
    let cert = ssl.join("fullchain.crt");
    let pem = fs::read(&cert).await.map_err(|e| file_error(&cert, e))?;
    let chain = CertificateDer::pem_slice_iter(&pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| file_error(&cert, e))?;
    if chain.is_empty() {
        return Err(file_error(&cert, "empty certificate chain"));
    }
    let key = read_key(&ssl.join("privkey.pem")).await?;
    let staple = ssl.join("stapling.ocsp");
    let ocsp = fs::read(&staple)
        .await
        .map_err(|e| file_error(&staple, e))?;
    if ocsp.is_empty() {
        return Err(file_error(&staple, "empty OCSP staple"));
    }
    qbase::endpoint::Endpoint::new(name, chain, key, ocsp)
        .map_err(|error| Error::new(ErrorCode::Identity, format!("credentials: {error}")))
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
