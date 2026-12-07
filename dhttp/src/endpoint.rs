//! Process-wide HTTP/3 network, endpoints (named or anonymous), pooling and serving.

use std::{
    collections::HashMap,
    future::IntoFuture,
    hash::{Hash, Hasher},
    io,
    sync::{Arc, Mutex, Weak},
};

use bytes::Bytes;
use dhttp_identity::name::DhttpName;
use futures::{FutureExt, TryFutureExt};
use h3x::{ReadRequest, ReadResponse, WriteRequest, WriteResponse};
use http_body_util::{BodyExt, Empty, Full};
use qconn::Scopes;
use qrecovery::{recv::StopSending, send::CancelStream};
use tower::ServiceExt;
use tower_service::Service;

use crate::{
    Anonymous, Body, BoxError, BoxFuture, DHTTP_ROOT_CA_DER, Error, NetworkBinding, OwnerHash,
    Result,
    interfaces::Interfaces,
    transport::{QuicTransport, configure_quic},
    uri,
};

type BoxService = tower::util::BoxCloneService<http::Request<Body>, http::Response<Body>, BoxError>;
type ListenerSlot = Mutex<Option<BoxService>>;
type H3 = h3x::H3Connection<QuicTransport>;
type Connections = h3x::Pool<ConnectionKey, QuicTransport, Error>;

static NETWORK: tokio::sync::OnceCell<Network> = tokio::sync::OnceCell::const_new();

struct Network {
    interfaces: Interfaces,
    listeners: Mutex<HashMap<Arc<str>, Weak<ListenerSlot>>>,
    pool: Connections,
}

/// Initialize the process-wide DHTTP network (idempotent).
pub async fn init() -> Result<()> {
    NETWORK
        .get_or_try_init(|| async {
            qtls::RootCerts::set([DHTTP_ROOT_CA_DER.to_vec().into()])?;
            let pool = Connections::new(connect);
            let interfaces = Interfaces::init().await?;
            Ok::<_, Error>(Network {
                interfaces,
                listeners: Mutex::new(HashMap::new()),
                pool,
            })
        })
        .await?;
    Ok(())
}

/// Incrementally refresh local interface bindings after foregrounding, wake, or network change.
pub async fn refresh() -> Result<()> {
    network()?.interfaces.refresh().await
}

/// Snapshot the currently active local interface bindings owned by DHTTP.
pub fn active_bindings() -> Result<Vec<NetworkBinding>> {
    network()?.interfaces.active_bindings()
}

fn network() -> Result<&'static Network> {
    NETWORK.get().ok_or(Error::NetworkNotInitialized)
}

/// An HTTP/3 endpoint with optional local credentials, matching `qconn::QuicEndpoint`.
/// Anonymous endpoints can send requests; listening requires a local identity.
#[derive(Clone, Default)]
pub struct Endpoint(Option<Arc<qbase::endpoint::Endpoint>>);

impl From<qbase::endpoint::Endpoint> for Endpoint {
    fn from(identity: qbase::endpoint::Endpoint) -> Self {
        Self(Some(Arc::new(identity)))
    }
}

impl From<Option<qbase::endpoint::Endpoint>> for Endpoint {
    fn from(identity: Option<qbase::endpoint::Endpoint>) -> Self {
        Self(identity.map(Arc::new))
    }
}

impl From<Arc<qbase::endpoint::Endpoint>> for Endpoint {
    fn from(identity: Arc<qbase::endpoint::Endpoint>) -> Self {
        Self(Some(identity))
    }
}

impl From<Option<Arc<qbase::endpoint::Endpoint>>> for Endpoint {
    fn from(identity: Option<Arc<qbase::endpoint::Endpoint>>) -> Self {
        Self(identity)
    }
}

impl From<Anonymous> for Endpoint {
    fn from(_: Anonymous) -> Self {
        Self(None)
    }
}

impl Endpoint {
    pub fn anonymous() -> Self {
        Self(None)
    }

    pub fn name(&self) -> Option<&str> {
        self.0.as_deref().map(qbase::endpoint::Endpoint::name)
    }

    pub fn identity(&self) -> Option<&Arc<qbase::endpoint::Endpoint>> {
        self.0.as_ref()
    }

    /// Build a signing authority sharing the same immutable credentials as QUIC.
    pub fn local_authority(&self) -> Result<Option<qtls::LocalAuthority>> {
        let Some(identity) = &self.0 else {
            return Ok(None);
        };
        qtls::LocalAuthority::from_signing_key(
            identity.name().into(),
            identity.cert_chain().to_vec(),
            identity.signing_key().clone(),
            identity.ocsp().to_vec(),
        )
        .map(Some)
        .map_err(|error| io::Error::other(error).into())
    }

    /// Replace the OCSP staple in memory without interrupting active listeners or connections.
    pub fn replace_identity(&self, replacement: Arc<qbase::endpoint::Endpoint>) -> Result<Self> {
        let Some(current) = &self.0 else {
            return Err(Error::InvalidRequest(
                "anonymous endpoint has no identity".into(),
            ));
        };
        if replacement.name() != current.name() {
            return Err(Error::InvalidRequest(format!(
                "endpoint name mismatch: expected {}, got {}",
                current.name(),
                replacement.name()
            )));
        }
        if replacement.cert_chain() != current.cert_chain() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "certificate chain changed; restart required",
            )
            .into());
        }
        qtls::validate_ocsp(
            replacement.ocsp(),
            replacement.cert_chain(),
            qtls::UnixTime::now(),
        )
        .map_err(io::Error::other)?;

        let replacement = Self::from(replacement);
        let net = network()?;
        let slot = net.listener(current.name());
        let service = slot.lock().unwrap();
        if service.is_some() {
            let registered = qconn::ServerRegistry::global()
                .get(Some(current.name()))
                .ok_or_else(|| io::Error::other("listener TLS registration disappeared"))?;
            let quic = configure_quic(qconn::QuicEndpoint::from(replacement.0.clone()), true)?;
            net.register(&replacement, quic, registered.scopes)?;
        }
        Ok(replacement)
    }

    pub fn request(&self, method: http::Method, uri: http::Uri) -> Request {
        let mut inner = http::Request::new(Empty::new());
        *inner.method_mut() = method;
        *inner.uri_mut() = uri;
        Request {
            endpoint: self.clone(),
            inner,
        }
    }

    pub fn get(&self, uri: http::Uri) -> Request {
        self.request(http::Method::GET, uri)
    }

    pub fn head(&self, uri: http::Uri) -> Request {
        self.request(http::Method::HEAD, uri)
    }

    pub fn post(&self, uri: http::Uri) -> Request {
        self.request(http::Method::POST, uri)
    }

    pub fn put(&self, uri: http::Uri) -> Request {
        self.request(http::Method::PUT, uri)
    }

    pub fn patch(&self, uri: http::Uri) -> Request {
        self.request(http::Method::PATCH, uri)
    }

    pub fn delete(&self, uri: http::Uri) -> Request {
        self.request(http::Method::DELETE, uri)
    }

    pub fn options(&self, uri: http::Uri) -> Request {
        self.request(http::Method::OPTIONS, uri)
    }

    /// Send a standard HTTP request and await its response.
    pub async fn send<B>(&self, req: http::Request<B>) -> Result<http::Response<Body>>
    where
        B: http_body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        let (sending, reading) = self.exchange(req).await?;
        let sending = async move {
            match sending.await {
                // A peer can send an early final response and stop the request body with H3_NO_ERROR.
                Err(Error::Http3(error)) if error.code == h3x::ErrorCode::NoError => Ok(()),
                result => result,
            }
        };
        Ok(tokio::try_join!(sending, reading)?.1)
    }

    /// Open an HTTP/3 exchange, returning independent upload and response futures.
    pub async fn exchange<B>(
        &self,
        mut req: http::Request<B>,
    ) -> Result<(BoxFuture<()>, BoxFuture<http::Response<Body>>)>
    where
        B: http_body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        let expected_owner = req.extensions_mut().remove::<OwnerHash>();
        let (expanded, remote) = uri::resolve_request_uri(self.name(), req.uri().clone())?;
        *req.uri_mut() = expanded;

        let net = network()?;
        let h3 = net.get_connection(self.clone(), Arc::from(remote)).await?;
        if let Some(expected) = &expected_owner {
            uri::verify_owner_hash(h3.transport().handshake.remote.as_ref(), expected)?;
        }
        let (writer, reader) = h3.open_bi().await?;
        let peer = h3.transport().handshake.remote.clone();
        let method = req.method().clone();
        let qpack = h3.qpack().clone();
        let sending = writer
            .write_request(req, qpack.clone())
            .map_err(Error::from)
            .boxed();
        let reading = reader
            .read_response(method, qpack)
            .map_ok(move |mut response| {
                if let Some(peer) = peer {
                    response.extensions_mut().insert(peer);
                }
                response
            })
            .map_err(Error::from)
            .boxed();
        Ok((sending, reading))
    }

    /// Synchronously register a Tower service for this endpoint. Dropping [`Listener`] unregisters it.
    pub fn listen<S, B>(&self, scopes: Scopes, service: S) -> Result<Listener>
    where
        S: Service<http::Request<Body>, Response = http::Response<B>> + Clone + Send + 'static,
        S::Future: Send + 'static,
        S::Error: Into<BoxError>,
        B: http_body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        let Some(identity) = &self.0 else {
            return Err(Error::InvalidRequest(
                "anonymous endpoint cannot listen".into(),
            ));
        };
        let net = network()?;
        let quic = configure_quic(qconn::QuicEndpoint::from(identity.clone()), true)?;
        let service = service
            .map_err(Into::into)
            .map_response(|res| res.map(|body| body.map_err(Into::into).boxed_unsync()))
            .boxed_clone();
        let name: Arc<str> = Arc::from(identity.name());
        let slot = net.listener(&name);
        {
            let mut registered = slot.lock().unwrap();
            if registered.is_some() || qconn::ServerRegistry::global().get(Some(&name)).is_some() {
                return Err(Error::AlreadyListening(name.to_string()));
            }
            net.register(self, quic, scopes)?;
            *registered = Some(service);
        }
        Ok(Listener { name, slot })
    }
}

/// Wrapper marking a request body for full-duplex streaming via `IntoFuture`.
pub struct Streaming<B>(B);

/// Thin fluent wrapper over `http::Request<B>` bound to an [`Endpoint`].
#[must_use = "await the request to send it"]
pub struct Request<B = Empty<Bytes>> {
    endpoint: Endpoint,
    inner: http::Request<B>,
}

impl<B> Request<B> {
    pub fn header(mut self, name: http::HeaderName, value: http::HeaderValue) -> Self {
        self.inner.headers_mut().insert(name, value);
        self
    }

    pub fn append_header(mut self, name: http::HeaderName, value: http::HeaderValue) -> Self {
        self.inner.headers_mut().append(name, value);
        self
    }

    /// Require the peer certificate to match this owner hash before opening a stream.
    pub fn owner(mut self, owner_hash: OwnerHash) -> Self {
        self.inner.extensions_mut().insert(owner_hash);
        self
    }

    /// Attach a streaming request body. Awaiting the request opens a full-duplex exchange
    /// returning independent upload and response futures.
    pub fn body<T>(self, body: T) -> Request<Streaming<T>> {
        Request {
            endpoint: self.endpoint,
            inner: self.inner.map(|_| Streaming(body)),
        }
    }

    /// Attach a buffered request body. Awaiting the request returns `http::Response<Body>`.
    pub fn bytes(self, data: impl Into<Bytes>) -> Request<Full<Bytes>> {
        Request {
            endpoint: self.endpoint,
            inner: self.inner.map(|_| Full::new(data.into())),
        }
    }
}

impl IntoFuture for Request<Empty<Bytes>> {
    type Output = Result<http::Response<Body>>;
    type IntoFuture = BoxFuture<http::Response<Body>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move { self.endpoint.send(self.inner).await })
    }
}

impl IntoFuture for Request<Full<Bytes>> {
    type Output = Result<http::Response<Body>>;
    type IntoFuture = BoxFuture<http::Response<Body>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move { self.endpoint.send(self.inner).await })
    }
}

impl<B> IntoFuture for Request<Streaming<B>>
where
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    type Output = Result<(BoxFuture<()>, BoxFuture<http::Response<Body>>)>;
    type IntoFuture = BoxFuture<(BoxFuture<()>, BoxFuture<http::Response<Body>>)>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move { self.endpoint.exchange(self.inner.map(|body| body.0)).await })
    }
}

/// RAII listener registration. Dropping it stops accepting new streams without closing outbound connections.
#[must_use = "dropping Listener stops serving incoming requests"]
pub struct Listener {
    name: Arc<str>,
    slot: Arc<ListenerSlot>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _retired = {
            let mut registered = self.slot.lock().unwrap();
            qconn::ServerRegistry::global().remove(&self.name);
            registered.take()
        };
    }
}

/// Only the endpoint names participate in pooling; credentials are used on cache miss.
#[derive(Clone)]
struct ConnectionKey {
    local: Endpoint,
    remote: Arc<str>,
}

impl ConnectionKey {
    fn names(&self) -> (Option<&str>, &str) {
        (self.local.name(), &self.remote)
    }
}

impl PartialEq for ConnectionKey {
    fn eq(&self, other: &Self) -> bool {
        self.names() == other.names()
    }
}

impl Eq for ConnectionKey {}

impl Hash for ConnectionKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.names().hash(state);
    }
}

impl Network {
    fn listener(&self, name: &str) -> Arc<ListenerSlot> {
        let mut names = self.listeners.lock().unwrap();
        if let Some(slot) = names.get(name).and_then(Weak::upgrade) {
            return slot;
        }
        if names.len() == names.capacity() {
            names.retain(|_, slot| slot.strong_count() != 0);
        }
        let slot = Arc::new(Mutex::new(None));
        names.insert(Arc::from(name), Arc::downgrade(&slot));
        slot
    }

    fn register(
        &'static self,
        endpoint: &Endpoint,
        quic: qconn::QuicEndpoint,
        scopes: Scopes,
    ) -> Result<()> {
        let endpoint = endpoint.clone();
        quic.listen(scopes, move |accepted| {
            if let Err(error) = self.accept(&endpoint, accepted) {
                tracing::debug!(endpoint = ?endpoint.name(), %error, "HTTP/3 setup failed");
            }
        })?;
        Ok(())
    }

    async fn get_connection(&'static self, local: Endpoint, remote: Arc<str>) -> Result<H3> {
        let key = ConnectionKey { local, remote };
        self.pool.get(&key).await
    }

    fn accept(
        &'static self,
        endpoint: &Endpoint,
        (remote, local, connection): qconn::Accepted,
    ) -> Result<()> {
        let key = remote.as_ref().map(|peer| ConnectionKey {
            local: endpoint.clone(),
            remote: Arc::from(peer.name()),
        });
        let callback: h3x::UnreusableCallback<_> = match &key {
            Some(key) => self.pool.on_unreusable(key.clone()),
            None => Box::new(|_| {}),
        };
        let transport = QuicTransport::new(connection, Some(local), remote, h3x::Role::Server)?;
        let h3 = H3::new(transport, h3x::Settings::default(), callback)?;
        if let Some(key) = key {
            let _ = self.pool.insert(key, h3.clone());
        }
        tokio::spawn(self.serve_connection(h3));
        Ok(())
    }

    async fn serve_connection(&'static self, h3: H3) {
        let handshake = &h3.transport().handshake;
        let slot = handshake
            .local
            .as_ref()
            .map(|local| self.listener(local.name()));
        loop {
            let (mut writer, mut reader) = match h3.accept_bi().await {
                Ok(stream) => stream,
                Err(error) => {
                    tracing::debug!(%error, "stopped accepting HTTP/3 streams");
                    break;
                }
            };
            let Some(service) = slot.as_ref().and_then(|slot| slot.lock().unwrap().clone()) else {
                let code = h3x::ErrorCode::RequestRejected.as_u64();
                reader.stop(code);
                writer.cancel(code);
                continue;
            };
            let qpack = h3.qpack().clone();
            let handshake = handshake.clone();
            let stream_id = writer.stream_id();
            tokio::spawn(async move {
                if let Err(error) = handle_request(service, writer, reader, qpack, handshake).await
                {
                    tracing::debug!(stream_id, %error, "request exchange failed");
                }
            });
        }
    }
}

async fn connect(
    key: ConnectionKey,
    on_unreusable: h3x::UnreusableCallback<QuicTransport>,
) -> Result<H3> {
    let net = network()?;
    let named = key.local.0.is_some();
    let quic = configure_quic(qconn::QuicEndpoint::from(key.local.0.clone()), named)?;
    let (local, remote, connection) = quic.connect(key.remote.to_string()).await?;
    let transport = QuicTransport::new(connection, local, Some(remote), h3x::Role::Client)?;
    let h3 = H3::new(transport, h3x::Settings::default(), on_unreusable)?;
    if named {
        tokio::spawn(net.serve_connection(h3.clone()));
    }
    Ok(h3)
}

struct CancelOnDrop<W: CancelStream>(Option<W>);

impl<W: CancelStream> Drop for CancelOnDrop<W> {
    fn drop(&mut self) {
        if let Some(mut writer) = self.0.take() {
            writer.cancel(h3x::ErrorCode::RequestCancelled.as_u64());
        }
    }
}

pub(crate) async fn handle_request<W, R>(
    mut app: BoxService,
    writer: W,
    reader: R,
    qpack: h3x::ArcQpack,
    handshake: Arc<qtls::HandshakeSummary>,
) -> Result<()>
where
    W: WriteResponse + CancelStream,
    R: ReadRequest,
{
    let mut writer = CancelOnDrop(Some(writer));
    let mut request = reader.read_request(qpack.clone()).await?;
    let method = request.method().clone();
    let uri = handshake.local.as_ref().and_then(|local| {
        let base = local
            .name()
            .ends_with(DhttpName::SUFFIX)
            .then_some(local.name());
        let uri = uri::expand_uri(base, request.uri().clone()).ok()?;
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
        return writer
            .0
            .take()
            .unwrap()
            .write_response(response, method, qpack)
            .await
            .map_err(Error::from);
    };
    *request.uri_mut() = uri;
    request.extensions_mut().insert((*handshake).clone());
    futures::future::poll_fn(|cx| app.poll_ready(cx)).await?;
    let response = app.call(request).await?;
    match writer
        .0
        .take()
        .unwrap()
        .write_response(response, method, qpack)
        .await
    {
        Err(h3x::Error::Stream(detail)) if detail.code == h3x::ErrorCode::NoError => Ok(()),
        result => result.map_err(Error::from),
    }
}

#[cfg(test)]
#[path = "../tests/unit/endpoint.rs"]
mod tests;
