//! Process-wide HTTP/3 network, endpoints (named or anonymous), pooling and serving.

use std::{
    collections::HashMap,
    fmt,
    future::{IntoFuture, ready},
    hash::{Hash, Hasher},
    io,
    sync::{Arc, Mutex, RwLock, Weak},
    time::Duration,
};

use bytes::Bytes;
use dhttp_identity::name::DhttpName;
use futures::{FutureExt, TryFutureExt};
use h3x::{ReadRequest, ReadResponse, WriteRequest, WriteResponse};
use http_body_util::{BodyExt, Empty, Full};
use qconn::Scopes;
use qrecovery::{recv::StopSending, send::CancelStream};
use tokio::{
    runtime::Handle,
    sync::watch,
    task::{JoinHandle, JoinSet},
};
use tower::ServiceExt;
use tower_service::Service;

use crate::{
    AddressBook, Anonymous, Body, BoxError, BoxFuture, DHTTP_ROOT_CA_DER, Error, NetworkBinding,
    OwnerHash, Result,
    interfaces::Interfaces,
    transport::{QuicTransport, configure_quic},
    uri,
};

type BoxService = tower::util::BoxCloneService<http::Request<Body>, http::Response<Body>, BoxError>;
type ListenerSlot = Mutex<Option<BoxService>>;
type H3 = h3x::H3Connection<QuicTransport>;
type Connections = h3x::Pool<ConnectionKey, QuicTransport, Error>;

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REQUESTS_PER_CONNECTION: usize = 128;

static NETWORK: tokio::sync::OnceCell<Network> = tokio::sync::OnceCell::const_new();

struct Network {
    interfaces: Interfaces,
    runtime: Handle,
    address_watches: Mutex<Vec<(Scopes, AddressWatch)>>,
    listeners: Mutex<HashMap<Arc<str>, Weak<ListenerSlot>>>,
    pool: Connections,
    stopping: watch::Sender<bool>,
    shutdown_lock: tokio::sync::Mutex<()>,
    servers: Mutex<JoinSet<()>>,
}

struct AddressWatch {
    sender: watch::Sender<Arc<[qdns::EndpointAddr]>>,
    task: JoinHandle<()>,
}

#[derive(Debug)]
struct AddressObserver(watch::Sender<Arc<[qdns::EndpointAddr]>>);

impl fmt::Display for AddressObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DHTTP address watcher")
    }
}

impl qdns::Publish for AddressObserver {
    fn publish<'a>(
        &'a self,
        endpoints: &mut dyn Iterator<Item = qdns::EndpointAddr>,
    ) -> qdns::PublishFuture<'a> {
        let mut snapshot: Vec<_> = endpoints.collect();
        snapshot.sort_unstable();
        snapshot.dedup();
        self.0.send_if_modified(|current| {
            if current.as_ref() == snapshot {
                return false;
            }
            *current = snapshot.into();
            true
        });
        Box::pin(ready(Ok(())))
    }
}

/// Initialize the process-wide DHTTP network (idempotent).
pub async fn init() -> Result<()> {
    let net = NETWORK
        .get_or_try_init(|| async {
            qtls::RootCerts::set([DHTTP_ROOT_CA_DER.to_vec().into()])?;
            let pool = Connections::new(connect);
            let interfaces = Interfaces::init().await?;
            Ok::<_, Error>(Network {
                interfaces,
                runtime: Handle::current(),
                address_watches: Mutex::new(Vec::new()),
                listeners: Mutex::new(HashMap::new()),
                pool,
                stopping: watch::Sender::new(false),
                shutdown_lock: tokio::sync::Mutex::new(()),
                servers: Mutex::new(JoinSet::new()),
            })
        })
        .await?;
    net.ensure_running()
}

/// Stop the process-wide DHTTP network and close its connections and listeners.
///
/// Call after completing application exchanges. Repeated calls are safe.
/// A shut-down network requires a new process to initialize again.
pub async fn shutdown() -> Result<()> {
    let Some(net) = NETWORK.get() else {
        return Ok(());
    };
    let _lock = net.shutdown_lock.lock().await;
    let mut servers = {
        let mut servers = net
            .servers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        net.stopping.send_replace(true);
        std::mem::take(&mut *servers)
    };
    close_connections(&net.pool);

    let listeners = {
        let mut listeners = net
            .listeners
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        std::mem::take(&mut *listeners)
    };
    for (name, slot) in listeners {
        if let Some(slot) = slot.upgrade() {
            unregister(&name, &slot);
        }
    }
    let address_watches = {
        let mut watches = net
            .address_watches
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        std::mem::take(&mut *watches)
    };
    for (_, watch) in &address_watches {
        watch.task.abort();
    }
    for (_, watch) in address_watches {
        let _ = watch.task.await;
    }

    while servers.join_next().await.is_some() {}
    close_connections(&net.pool);
    net.interfaces.shutdown().await;
    Ok(())
}

/// Incrementally refresh local interface bindings after foregrounding, wake, or network change.
pub async fn refresh() -> Result<()> {
    let net = network()?;
    net.ensure_running()?;
    net.interfaces.refresh().await
}

/// Snapshot the currently active local interface bindings owned by DHTTP.
pub fn active_bindings() -> Result<Vec<NetworkBinding>> {
    let net = network()?;
    net.ensure_running()?;
    net.interfaces.active_bindings()
}

/// Subscribe to the current local bindings owned by DHTTP and subsequent changes.
pub fn watch_bindings() -> Result<watch::Receiver<Arc<[NetworkBinding]>>> {
    let net = network()?;
    net.ensure_running()?;
    net.interfaces.watch_bindings()
}

/// Subscribe to changes to the addresses published for these scopes.
///
/// For a scope combination first observed here, the snapshot is empty until the address book publishes.
pub fn watch_addresses(scopes: Scopes) -> Result<watch::Receiver<Arc<[qdns::EndpointAddr]>>> {
    let net = network()?;
    net.ensure_running()?;
    let mut watches = net
        .address_watches
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    // Shutdown marks the network stopped before taking this lock to drain the tasks.
    net.ensure_running()?;
    if let Some((_, watch)) = watches.iter().find(|(current, _)| *current == scopes) {
        return Ok(watch.sender.subscribe());
    }

    let (sender, receiver) = watch::channel(Arc::from([]));
    let observer = Arc::new(AddressObserver(sender.clone()));
    let task = net.runtime.spawn(
        AddressBook::global()
            .clone()
            .change_then_publish_with_scope(observer, scopes),
    );
    watches.push((scopes, AddressWatch { sender, task }));
    Ok(receiver)
}

fn network() -> Result<&'static Network> {
    NETWORK.get().ok_or(Error::NetworkNotInitialized)
}

/// An HTTP/3 endpoint with optional local credentials, matching `qconn::QuicEndpoint`.
/// Anonymous endpoints can send requests; listening requires a local identity.
#[derive(Clone, Default)]
pub struct Endpoint(Option<Arc<Credentials>>);

type Identity = Arc<qbase::endpoint::Endpoint>;

struct Credentials {
    name: Arc<str>,
    identity: RwLock<Identity>,
}

impl From<qbase::endpoint::Endpoint> for Endpoint {
    fn from(identity: qbase::endpoint::Endpoint) -> Self {
        Self::from(Arc::new(identity))
    }
}

impl From<Option<qbase::endpoint::Endpoint>> for Endpoint {
    fn from(identity: Option<qbase::endpoint::Endpoint>) -> Self {
        Self::from(identity.map(Arc::new))
    }
}

impl From<Arc<qbase::endpoint::Endpoint>> for Endpoint {
    fn from(identity: Arc<qbase::endpoint::Endpoint>) -> Self {
        Self::from(Some(identity))
    }
}

impl From<Option<Arc<qbase::endpoint::Endpoint>>> for Endpoint {
    fn from(identity: Option<Arc<qbase::endpoint::Endpoint>>) -> Self {
        Self(identity.map(|identity| {
            Arc::new(Credentials {
                name: Arc::from(identity.name()),
                identity: RwLock::new(identity),
            })
        }))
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
        self.0.as_ref().map(|credentials| credentials.name.as_ref())
    }

    /// Snapshot the current credentials. Call again after replacing an OCSP staple.
    pub fn identity(&self) -> Option<Arc<qbase::endpoint::Endpoint>> {
        self.0.as_ref().map(|credentials| {
            credentials
                .identity
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .clone()
        })
    }

    /// Build a signing authority sharing the same immutable credentials as QUIC.
    pub fn local_authority(&self) -> Result<Option<qtls::LocalAuthority>> {
        let Some(identity) = self.identity() else {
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

    /// Replace the OCSP staple for this endpoint and all its clones.
    /// Established connections retain their verified handshake credentials.
    pub fn replace_identity(&self, replacement: Arc<qbase::endpoint::Endpoint>) -> Result<Self> {
        let Some(credentials) = &self.0 else {
            return Err(Error::InvalidRequest(
                "anonymous endpoint has no identity".into(),
            ));
        };
        let mut current = credentials
            .identity
            .write()
            .unwrap_or_else(|error| error.into_inner());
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

        let net = match network() {
            Ok(net) => net,
            Err(Error::NetworkNotInitialized) => {
                *current = replacement;
                return Ok(self.clone());
            }
            Err(error) => return Err(error),
        };
        let slot = net.listener(current.name());
        let service = slot.lock().unwrap_or_else(|error| error.into_inner());
        net.ensure_running()?;
        if service.is_some() {
            let registered = qconn::ServerRegistry::global()
                .get(Some(current.name()))
                .ok_or_else(|| io::Error::other("listener TLS registration disappeared"))?;
            let quic = configure_quic(qconn::QuicEndpoint::from(replacement.clone()), false)?;
            net.register(self, quic, registered.scopes)?;
        }
        *current = replacement;
        Ok(self.clone())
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
        let key = ConnectionKey {
            local: self.clone(),
            remote: Arc::from(remote),
        };
        let (h3, (writer, reader)) = connection_timeout(async {
            let h3 = net.get_connection(&key).await?;
            if let Some(expected) = &expected_owner {
                check_pooled_identity(
                    &net.pool,
                    &key,
                    &h3,
                    uri::verify_owner_hash(h3.transport().handshake.remote.as_ref(), expected),
                )?;
            }
            let streams = h3.open_bi().await?;
            Ok((h3, streams))
        })
        .await?;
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
        let Some(credentials) = &self.0 else {
            return Err(Error::InvalidRequest(
                "anonymous endpoint cannot listen".into(),
            ));
        };
        let net = network()?;
        let identity = credentials
            .identity
            .read()
            .unwrap_or_else(|error| error.into_inner());
        let quic = configure_quic(qconn::QuicEndpoint::from(identity.clone()), false)?;
        let service = service
            .map_err(Into::into)
            .map_response(|res| res.map(|body| body.map_err(Into::into).boxed_unsync()))
            .boxed_clone();
        let name: Arc<str> = Arc::from(identity.name());
        let slot = net.listener(&name);
        {
            let mut registered = slot.lock().unwrap_or_else(|error| error.into_inner());
            net.ensure_running()?;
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
        unregister(&self.name, &self.slot);
    }
}

fn unregister(name: &str, slot: &ListenerSlot) {
    let _retired = {
        let mut registered = slot.lock().unwrap_or_else(|error| error.into_inner());
        if registered.is_some() {
            qconn::ServerRegistry::global().remove(name);
        }
        registered.take()
    };
}

/// Outbound pool key: only the endpoint names participate in pooling; credentials are used on cache miss.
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
    fn ensure_running(&self) -> Result<()> {
        if *self.stopping.borrow() {
            return Err(stopped());
        }
        Ok(())
    }

    fn listener(&self, name: &str) -> Arc<ListenerSlot> {
        let mut names = self
            .listeners
            .lock()
            .unwrap_or_else(|error| error.into_inner());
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
            if let Err(error) = self.accept(accepted) {
                tracing::debug!(endpoint = ?endpoint.name(), %error, "HTTP/3 setup failed");
            }
        })?;
        Ok(())
    }

    async fn get_connection(&self, key: &ConnectionKey) -> Result<H3> {
        let mut stopping = self.stopping.subscribe();
        tokio::select! {
            biased;
            _ = stopping.wait_for(|stopping| *stopping) => Err(stopped()),
            result = self.pool.get(key) => {
                let connection = result.map_err(Arc::unwrap_or_clone)?;
                if let Err(error) = self.ensure_running() {
                    close_h3(&connection);
                    return Err(error);
                }
                Ok(connection)
            }
        }
    }

    fn start_serving(&'static self, servers: &mut JoinSet<()>, h3: H3) {
        while servers.try_join_next().is_some() {}
        servers.spawn(self.serve_connection(h3));
    }

    fn accept(&'static self, (remote, local, connection): qconn::Accepted) -> Result<()> {
        let transport = QuicTransport::new(connection, Some(local), remote, h3x::Role::Server)?;
        let mut servers = self
            .servers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Err(error) = self.ensure_running() {
            close_transport(&transport);
            return Err(error);
        }
        let h3 = H3::new(transport, h3x::Settings::default(), |_| {})?;
        self.start_serving(&mut servers, h3);
        Ok(())
    }

    async fn serve_connection(&'static self, h3: H3) {
        let handshake = &h3.transport().handshake;
        let slot = handshake
            .local
            .as_ref()
            .map(|local| self.listener(local.name()));
        let mut requests = JoinSet::new();
        let mut stopping = self.stopping.subscribe();
        tokio::select! {
            biased;
            _ = async {
                let _ = stopping.wait_for(|stopping| *stopping).await;
            } => {
                close_h3(&h3);
                requests.shutdown().await;
            }
            _ = async {
                loop {
                    let (mut writer, mut reader) = tokio::select! {
                        biased;
                        _ = requests.join_next(), if !requests.is_empty() => continue,
                        stream = h3.accept_bi() => match stream {
                            Ok(stream) => stream,
                            Err(error) => {
                                tracing::debug!(%error, "stopped accepting HTTP/3 streams");
                                break;
                            }
                        },
                    };
                    let service = slot.as_ref().and_then(|slot| {
                        (requests.len() < MAX_REQUESTS_PER_CONNECTION && admits_requests(h3.transport()))
                            .then(|| {
                                slot.lock()
                                    .unwrap_or_else(|error| error.into_inner())
                                    .clone()
                            })
                            .flatten()
                    });
                    let Some(service) = service else {
                        let code = h3x::ErrorCode::RequestRejected.as_u64();
                        reader.stop(code);
                        writer.cancel(code);
                        continue;
                    };
                    let qpack = h3.qpack().clone();
                    let handshake = handshake.clone();
                    let stream_id = writer.stream_id();
                    requests.spawn(async move {
                        if let Err(error) = handle_request(service, writer, reader, qpack, handshake).await
                        {
                            tracing::debug!(stream_id, %error, "request exchange failed");
                        }
                    });
                }
                while requests.join_next().await.is_some() {}
            } => {}
        }
    }
}

fn stopped() -> Error {
    io::Error::new(io::ErrorKind::NotConnected, "DHTTP network is shut down").into()
}

fn admits_requests(transport: &QuicTransport) -> bool {
    if transport.role == h3x::Role::Server {
        return true;
    }

    // A peer can open a reverse stream only on a path currently permitted by
    // the local listener. Streams do not identify which QUIC path carried
    // their frames, so all validated paths must be within its current scope.
    transport
        .handshake
        .local
        .as_ref()
        .and_then(|local| qconn::ServerRegistry::global().get(Some(local.name())))
        .is_some_and(|listener| {
            let paths = transport.connection.validated_paths();
            !paths.is_empty() && paths.iter().all(|path| path.belongs_to(listener.scopes))
        })
}

async fn connection_timeout<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(CONNECTION_TIMEOUT, future)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DHTTP connection deadline elapsed"))?
}

fn check_pooled_identity<K, T>(
    pool: &h3x::Pool<K, T, Error>,
    key: &K,
    connection: &h3x::H3Connection<T>,
    identity_result: Result<()>,
) -> Result<()>
where
    K: Clone + Eq + Hash + Send + Sync + 'static,
    T: h3x::Transport,
{
    if matches!(identity_result, Err(Error::RemoteIdentityChanged))
        && pool.remove_connection(key, connection)
    {
        close_h3(connection);
    }
    identity_result
}

fn close_h3<T: h3x::Transport>(h3: &h3x::H3Connection<T>) {
    let _ = h3.close("DHTTP connection retired", h3x::ErrorCode::NoError.as_u64());
}

fn close_transport(transport: &QuicTransport) {
    use h3x::Transport;
    let _ = transport.close(
        "DHTTP network is shut down".into(),
        h3x::ErrorCode::NoError.as_u64(),
    );
}

fn close_connections<K, T>(pool: &h3x::Pool<K, T, Error>)
where
    K: Clone + Eq + Hash + Send + Sync + 'static,
    T: h3x::Transport,
{
    for connection in pool.drain() {
        close_h3(&connection);
    }
}

async fn connect(
    key: ConnectionKey,
    on_unreusable: h3x::UnreusableCallback<QuicTransport>,
) -> Result<H3> {
    let net = network()?;
    net.ensure_running()?;
    let identity = key.local.identity();
    // Released DHTTP peers use an authenticated incoming connection for
    // subsequent requests to the same named peer.
    let allow_reverse_streams = key
        .local
        .name()
        .is_some_and(|name| qconn::ServerRegistry::global().get(Some(name)).is_some());
    let quic = configure_quic(qconn::QuicEndpoint::from(identity), allow_reverse_streams)?;
    let (local, remote, connection) =
        connection_timeout(async { Ok(quic.connect(key.remote.to_string()).await?) }).await?;
    let transport = QuicTransport::new(connection, local, Some(remote), h3x::Role::Client)?;
    let mut servers = net
        .servers
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if let Err(error) = net.ensure_running() {
        close_transport(&transport);
        return Err(error);
    }
    let h3 = H3::new(transport, h3x::Settings::default(), on_unreusable)?;
    if allow_reverse_streams {
        net.start_serving(&mut servers, h3.clone());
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
        (uri.scheme() == Some(&http::uri::Scheme::HTTPS)
            && !authority.as_str().contains('@')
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
