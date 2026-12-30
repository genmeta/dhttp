mod client;
mod load;
mod server;

use std::{
    collections::HashMap,
    io,
    sync::{Arc, OnceLock, RwLock, RwLockReadGuard},
};

use derive_more::{Deref, DerefMut};
use dquic::{ArcQuicEndpoint, ddns::DhttpNameExt};
use h3x::H3Connection;
use tokio::io::AsyncWriteExt;

pub use client::ClientAction;
pub use load::Load;
pub use server::ServerAction;

use crate::{
    Endpoint, H3ErrorCode, LocalAuthority, RemoteAuthority, Result, Scopes, Settings, StatusCode,
    pool::{H3Conn, POOLS, Pool},
    router::Router,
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
                Some(peer) => Pool::for_local(Some(local.clone())).add(
                    &peer.name().to_ascii_lowercase(),
                    quic.clone(),
                    peer.clone(),
                    settings,
                ),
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
