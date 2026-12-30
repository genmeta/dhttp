mod client;
mod load;
mod router;
mod server;

use std::{
    collections::HashMap,
    sync::{Arc, OnceLock, RwLock},
};

use derive_more::{Deref, DerefMut};
use dquic::{ArcQuicEndpoint, ddns::DhttpNameExt};
use h3x::H3Connection;
use tokio::io::AsyncWriteExt;

pub use client::AsClient;
pub use load::Load;
pub use router::Router;
pub use server::AsServer;

use crate::{
    Endpoint, H3ErrorCode, LocalAuthority, RemoteAuthority, Result, Scopes, Settings, StatusCode,
    pool::{H3Conn, Pools},
};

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

    pub fn try_get(&self, name: Option<&str>) -> Option<ArcH3Endpoint> {
        self.0
            .read()
            .unwrap()
            .get(&name.map(str::to_ascii_lowercase))
            .cloned()
    }

    fn get(&self, identity: Option<Arc<Endpoint>>) -> ArcH3Endpoint {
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
}

impl From<Arc<Endpoint>> for ArcH3Endpoint {
    fn from(identity: Arc<Endpoint>) -> Self {
        H3EndpointRegistry::global().get(Some(identity))
    }
}

impl ArcH3Endpoint {
    pub fn anonymous() -> Self {
        H3EndpointRegistry::global().get(None)
    }

    pub fn scopes(&self) -> Option<Scopes> {
        self.0.read().unwrap().scopes()
    }

    /// Applies to the next connections in both directions.
    pub fn set_settings(&self, settings: Settings) {
        self.0.write().unwrap().settings = settings;
    }

    /// Unregister this endpoint and stop listening. Existing connections keep their routes.
    pub fn dismiss(self) {
        let quic = self.0.read().unwrap().endpoint.clone();
        let key = quic.endpoint().map(|ep| ep.name().to_ascii_lowercase());
        let mut endpoints = H3EndpointRegistry::global().0.write().unwrap();
        if !endpoints
            .get(&key)
            .is_some_and(|ep| Arc::ptr_eq(&ep.0, &self.0))
        {
            return;
        }
        endpoints.remove(&key);
        quic.dismiss();
        Pools::global().remove(key.as_deref());
    }

    /// Listen for incoming QUIC connections within `scopes`. Each accepted
    /// connection starts an HTTP/3 request loop using this endpoint's routes.
    pub fn listen(&self, scopes: impl Into<Scopes>) -> Result<()> {
        let owner = Arc::downgrade(&self.0);
        let quic_endpoint = self.0.read().unwrap().endpoint.clone();
        quic_endpoint.listen(scopes, move |(remote, local, quic)| {
            let Some(inner) = owner.upgrade() else {
                return drop(quic.close(H3ErrorCode::NoError.into(), "endpoint dismissed"));
            };
            let settings = inner.read().unwrap().settings.clone();
            let h3 = match &remote {
                Some(peer) => Pools::global().get(Some(local.clone())).add(
                    &peer.name().to_ascii_lowercase(),
                    quic.clone(),
                    peer.clone(),
                    settings,
                ),
                None => H3Connection::new(quic.clone(), local.name(), settings),
            };
            match h3 {
                Ok(h3) => ArcH3Endpoint(inner).serve(h3, local, remote),
                Err(error) => drop(quic.close(error.code.into(), &error.reason)),
            }
        })?;
        Ok(())
    }

    /// Dispatch requests on one established HTTP/3 connection. Both accepted
    /// connections and named outbound connections can receive requests.
    fn serve(self, h3: H3Conn, local: LocalAuthority, remote: Option<RemoteAuthority>) {
        tokio::spawn(async move {
            h3.listen(|req, mut res| async {
                let uri = req.uri()?;
                if uri.scheme_str() != Some("https")
                    || !uri.host().is_some_and(|host| host.equal(local.name()))
                {
                    res.set_status(StatusCode::MISDIRECTED_REQUEST);
                    res.shutdown().await?;
                    return Ok(());
                }
                let method = req.method()?;
                let handle = self.0.read().unwrap().router.lookup(&method, uri.path());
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
            })
            .await
        });
    }
}
