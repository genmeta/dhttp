use crate::{BodyReader, Error, ErrorCode, Result, UploadBody, lifecycle::Scope};
use dhttp::{ArcH3Endpoint, ClientAction, Endpoint, Load, ReadResponse, WriteRequest};
use http_body_util::BodyExt;
use std::{
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::sync::oneshot;

/// Shared SDK handle. Clones share ownership; separately loaded handles do not.
/// Closing one handle leaves the global network and other handles usable.
#[derive(Clone)]
pub struct Client {
    pub(crate) inner: Arc<ClientInner>,
}

pub(crate) struct ClientInner {
    pub endpoint: RwLock<Option<Arc<Endpoint>>>,
    pub scope: Scope,
    pub profile: Option<PathBuf>,
    pub control: tokio::sync::Mutex<()>,
}

impl Client {
    pub fn anonymous() -> Self {
        Self::new(None, None)
    }

    pub async fn load(name: impl AsRef<str>) -> Result<Self> {
        let identity = Endpoint::load(name.as_ref())
            .await
            .map_err(identity_error)?;
        Ok(Self::new(Some(identity), None))
    }

    pub async fn load_from(path: impl AsRef<Path>) -> Result<Self> {
        let path = std::path::absolute(path.as_ref())?;
        let identity = Endpoint::load_from_path(&path)
            .await
            .map_err(identity_error)?;
        Ok(Self::new(Some(identity), Some(path)))
    }

    pub fn from_endpoint(endpoint: Arc<Endpoint>) -> Self {
        Self::new(Some(endpoint), None)
    }

    fn new(endpoint: Option<Arc<Endpoint>>, profile: Option<PathBuf>) -> Self {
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
        self.inner
            .endpoint
            .read()
            .unwrap()
            .as_ref()
            .map(|ep| ep.name().to_owned())
    }

    pub async fn local_authority(&self) -> Result<Option<dhttp::LocalAuthority>> {
        self.inner.scope.ensure_open()?;
        self.inner
            .endpoint
            .read()
            .unwrap()
            .as_ref()
            .map(|ep| {
                dhttp::LocalAuthority::from_signing_key(
                    ep.name().into(),
                    ep.cert_chain().to_vec(),
                    ep.signing_key().clone(),
                    ep.ocsp().to_vec(),
                )
                .map_err(identity_error)
            })
            .transpose()
    }

    /// Apply a successful OCSP replacement to the endpoint shared by this handle.
    /// A failed reload leaves its previous endpoint intact.
    pub async fn reload(&self) -> Result<()> {
        let _control = self.inner.control.lock().await;
        self.inner.scope.ensure_open()?;
        let name = self.name().await.ok_or_else(|| {
            Error::new(ErrorCode::Identity, "anonymous client has no credentials")
        })?;
        let replacement = match &self.inner.profile {
            Some(path) => Endpoint::load_from_path(path).await,
            None => Endpoint::load(&name).await,
        }
        .map_err(identity_error)?;
        *self.inner.endpoint.write().unwrap() = Some(replacement);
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
        let endpoint = self.inner.endpoint.read().unwrap().clone();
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
    pub expected_remote_owner_hash: Option<String>,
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
    endpoint: Option<Arc<Endpoint>>,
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
    let method = message.method().clone();
    let uri = message.uri().clone();
    let (upload, response) = endpoint
        .map_or_else(ArcH3Endpoint::anonymous, ArcH3Endpoint::from)
        .execute(method.clone(), uri)
        .await?;
    if let Some(owner) = options.expected_remote_owner_hash {
        let remote = response
            .extension::<dhttp::RemoteAuthority>()?
            .ok_or_else(|| identity_error("missing server identity"))?;
        let (_, actual) = subject_key(remote.certificates())?;
        if actual != owner {
            return Err(Error::new(
                ErrorCode::RemoteIdentityChanged,
                "remote owner mismatch",
            ));
        }
    }
    *message.uri_mut() = upload.uri()?;
    message.extensions_mut().remove::<dhttp::LocalAuthority>();
    message.extensions_mut().remove::<dhttp::RemoteAuthority>();
    if let Some(trailers) = message.extensions_mut().remove::<dhttp::Trailers>() {
        for (name, value) in &trailers.headers() {
            upload.append_trailer(name.clone(), value.clone());
        }
    }
    let pumping = async { Ok(upload.write_request(message).await?) };
    let receiving = async move {
        let response = response.read_response(method).await?;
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

fn identity_error(error: impl std::fmt::Display) -> Error {
    Error::new(ErrorCode::Identity, error.to_string())
}

pub(crate) fn subject_key(certs: &[dhttp::CertificateDer<'_>]) -> Result<(Vec<u8>, String)> {
    use x509_parser::{
        extensions::ParsedExtension, oid_registry::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER,
        parse_x509_certificate,
    };
    let bad = || identity_error("invalid DHTTP subject key identifier");
    let (_, leaf) = parse_x509_certificate(certs.first().ok_or_else(bad)?).map_err(|_| bad())?;
    let ext = leaf
        .get_extension_unique(&OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
        .map_err(|_| bad())?
        .ok_or_else(bad)?;
    let ParsedExtension::SubjectKeyIdentifier(id) = ext.parsed_extension() else {
        return Err(bad());
    };
    let mut fields = std::str::from_utf8(id.0).map_err(|_| bad())?.split(':');
    let sequence = fields
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(bad)?;
    if sequence > i32::MAX as u32 || !matches!(fields.next(), Some("0" | "1")) {
        return Err(bad());
    }
    let owner = fields.next().ok_or_else(bad)?;
    if fields.next().is_some()
        || owner.len() != 64
        || !owner
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(bad());
    }
    Ok((id.0.to_vec(), owner.into()))
}
