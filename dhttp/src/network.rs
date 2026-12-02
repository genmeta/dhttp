//! Process-wide network initialization, HTTP/3 connection pool and service registry.
mod connection;
mod interfaces;

use crate::{Body, BoxError, Endpoint, Error, Result};
use connection::Connections;
use qconn::Scopes;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, Weak},
};

pub(crate) type BoxService =
    tower::util::BoxCloneService<http::Request<Body>, http::Response<Body>, BoxError>;

static NETWORK: tokio::sync::OnceCell<DhttpNetwork> = tokio::sync::OnceCell::const_new();
type Listener = Mutex<Option<BoxService>>;

/// A live local binding owned by the DHTTP network.
/// Consumers can use this snapshot to synchronize discovery resources without
/// accessing transport sockets or creating another interface watcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkBinding {
    pub device: String,
    pub address: std::net::SocketAddr,
}

pub struct DhttpNetwork {
    interfaces: interfaces::Interfaces,
    listeners: Mutex<HashMap<Arc<str>, Weak<Listener>>>,
    pool: Arc<Mutex<Option<Connections>>>,
}

impl DhttpNetwork {
    /// Prepare all available interfaces and watch for subsequent interface changes.
    /// Repeated or concurrent calls return the same process-wide network. Individual
    /// binding failures are logged and retried on interface changes and periodic checks.
    /// NAT classification runs once per binding in the maintenance task; subsequent
    /// STUN binding heartbeats keep mappings alive. Initialization does not wait for STUN.
    /// The Tokio runtime must remain alive for the lifetime of the network.
    pub async fn init() -> Result<&'static Self> {
        NETWORK
            .get_or_try_init(|| async {
                crate::trust::initialize()?;
                let pool = Arc::new(Mutex::new(Some(Connections::new())));
                let interfaces = interfaces::Interfaces::init(pool.clone()).await?;
                Ok::<_, Error>(Self {
                    interfaces,
                    listeners: Mutex::new(HashMap::new()),
                    pool,
                })
            })
            .await
    }

    pub fn global() -> Result<&'static Self> {
        NETWORK.get().ok_or(Error::NetworkNotInitialized)
    }

    /// Snapshot the currently live bindings owned by this network.
    /// The snapshot is unordered and can change after this call. Discovery libraries
    /// should reconcile their resources against subsequent snapshots.
    /// Returns an error if the network maintenance task has stopped.
    pub fn active_bindings(&self) -> Result<Vec<NetworkBinding>> {
        self.interfaces.active_bindings()
    }

    /// Refresh network resources after foregrounding or an interface change.
    /// No preceding suspend call is required. State changes are serialized with interface polling.
    /// Returns after refreshing the interface watcher and scanning current bindings,
    /// preserving live sockets and their ports. Dock maintains NAT mappings in the background.
    /// Individual binding failures are logged and retried by periodic maintenance.
    /// Does not wait for STUN or guarantee Internet reachability, reconnect terminated
    /// connections, or replay HTTP requests. The original Tokio runtime must remain alive.
    pub async fn resume(&self) -> Result<()> {
        self.interfaces.refresh(false).await
    }

    /// Rebuild this process's interface bindings after confirmed OS sleep.
    /// Active exchanges end; the application decides how to resume them.
    pub async fn restart_after_wake(&self) -> Result<()> {
        self.interfaces.refresh(true).await
    }

    // Independently loaded endpoints and existing connections share this name's service slot.
    fn listener(&self, name: &str) -> Arc<Listener> {
        let mut names = self.listeners.lock().unwrap();
        if let Some(slot) = names.get(name).and_then(Weak::upgrade) {
            return slot;
        }
        // Reclaim unused local names before growing the registry.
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
        mut quic: qconn::QuicEndpoint,
        scopes: Scopes,
    ) -> std::result::Result<(), qconn::Error> {
        quic.track_connections(move || {
            self.pool
                .lock()
                .unwrap()
                .as_ref()
                .map(|pool| pool.quic.clone())
        });
        let endpoint = endpoint.clone();
        quic.listen(scopes, move |accepted| {
            if let Err(error) = self.accept(&endpoint, accepted) {
                tracing::debug!(endpoint = endpoint.name(), %error, "HTTP/3 setup failed");
            }
        })
    }

    pub(crate) async fn listen(
        &'static self,
        endpoint: &Endpoint,
        scopes: Scopes,
        service: BoxService,
    ) -> Result<crate::ListenFuture> {
        let quic =
            crate::transport::configure_quic(qconn::QuicEndpoint::from(endpoint.identity.clone()))?;
        let name = endpoint.name().to_owned();
        let slot = self.listener(&name);
        {
            let mut registered = slot.lock().unwrap();
            if registered.is_some() {
                return Err(Error::AlreadyListening);
            }
            if qconn::ServerRegistry::global().get(Some(&name)).is_some() {
                return Err(Error::NameInUse { name });
            }
            self.register(endpoint, quic, scopes)?;
            *registered = Some(service);
        }
        let cleanup = scopeguard::guard(slot, move |slot| {
            let _retired_service = {
                let mut registered = slot.lock().unwrap();
                qconn::ServerRegistry::global().remove(&name);
                registered.take()
            };
        });
        Ok(Box::pin(async move {
            let _cleanup = cleanup;
            std::future::pending::<()>().await;
        }))
    }
}

impl Endpoint {
    /// Rebuild immutable credentials and replace an existing TLS registration.
    /// The application callback, listener lifetime, scopes and connection pool remain owned by Network.
    /// Certificate/key rotation requires application restart; this operation renews only the staple.
    pub async fn reload(&self) -> Result<Self> {
        self.replace_staple(Self::load(self.name()).await?)
    }

    /// Reload the staple from an explicit profile without changing DHTTP_HOME.
    /// The profile must retain this endpoint's name and certificate chain.
    pub async fn reload_from(&self, path: impl AsRef<std::path::Path>) -> Result<Self> {
        self.replace_staple(Self::load_from(path).await?)
    }

    fn replace_staple(&self, replacement: Self) -> Result<Self> {
        if replacement.name() != self.name() {
            return Err(Error::InvalidName {
                name: replacement.name().to_owned(),
            });
        }
        if replacement.identity.cert_chain() != self.identity.cert_chain() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "certificate chain changed; restart required",
            )
            .into());
        }
        qtls::validate_ocsp(
            replacement.identity.ocsp(),
            replacement.identity.cert_chain(),
            qtls::UnixTime::now(),
        )
        .map_err(std::io::Error::other)?;
        let network = DhttpNetwork::global()?;
        let slot = network.listener(self.name());
        let service = slot.lock().unwrap();
        if service.is_some() {
            let registered = qconn::ServerRegistry::global()
                .get(Some(self.name()))
                .ok_or_else(|| std::io::Error::other("listener TLS registration disappeared"))?;
            let mut quic = crate::transport::configure_quic(qconn::QuicEndpoint::from(
                replacement.identity.clone(),
            ))?;
            for (id, value) in registered.server_parameters.iter() {
                quic.set_parameters(qbase::role::Role::Server, *id, value.clone())
                    .map_err(std::io::Error::other)?;
            }
            network
                .register(&replacement, quic, registered.scopes)
                .map_err(std::io::Error::other)?;
        }
        Ok(replacement)
    }
}
