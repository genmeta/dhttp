//! Connection pool identity, outgoing handshakes and bidirectional request driving.
use super::DhttpNetwork;
use crate::{Endpoint, Result, endpoint::handle_request, transport::QuicTransport};
use qrecovery::{recv::StopSending, send::CancelStream};
use std::{
    hash::{Hash, Hasher},
    sync::Arc,
};

/// The local endpoint supplies credentials on a cache miss. Only its name participates in reuse.
#[derive(Clone)]
pub(super) struct ConnectionKey {
    local: Option<Endpoint>,
    remote: Arc<str>,
}

impl ConnectionKey {
    fn names(&self) -> (Option<&str>, &str) {
        (self.local.as_ref().map(Endpoint::name), &self.remote)
    }
}

// The same named peers share a pool entry regardless of who initiated the connection.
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

pub(super) type H3 = h3x::H3Connection<QuicTransport>;

pub(super) type Connections = h3x::Pool<ConnectionKey, QuicTransport, crate::Error>;

impl DhttpNetwork {
    pub(crate) async fn get_connection(
        &'static self,
        local: Option<Endpoint>,
        remote: Arc<str>,
    ) -> Result<H3> {
        let key = ConnectionKey { local, remote };
        let result = tokio::time::timeout(std::time::Duration::from_secs(30), self.pool.get(&key))
            .await
            .map_err(std::io::Error::other)?;
        match &result {
            Ok(h3) => {
                tracing::trace!(peers = ?key.names(), paths = ?h3.transport().connection.validated_paths(), "HTTP/3 connection ready for outgoing request")
            }
            Err(error) => {
                tracing::trace!(peers = ?key.names(), %error, "HTTP/3 connection acquisition failed")
            }
        }
        result
    }

    pub(super) fn accept(
        &'static self,
        endpoint: &Endpoint,
        (remote, local, connection): qconn::Accepted,
    ) -> Result<()> {
        let key = remote.as_ref().map(|peer| ConnectionKey {
            local: Some(endpoint.clone()),
            remote: Arc::from(peer.name()),
        });
        let callback: h3x::UnreusableCallback<_> = match &key {
            Some(key) => self.pool.on_unreusable(key.clone()),
            None => Box::new(|_| {}),
        };
        let transport = QuicTransport::new(connection, Some(local), remote, h3x::Role::Server)?;
        let h3 = H3::new(transport, h3x::Settings::default(), callback)?;
        if let Some(key) = &key {
            let _ = self.pool.insert(key.clone(), h3.clone());
        }
        tokio::spawn(self.serve_connection(key, h3));
        Ok(())
    }

    async fn serve_connection(&'static self, key: Option<ConnectionKey>, h3: H3) {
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
            let service = slot.as_ref().and_then(|slot| slot.lock().unwrap().clone());
            let Some(service) = service else {
                let code = h3x::ErrorCode::RequestRejected.as_u64();
                reader.stop(code);
                writer.cancel(code);
                continue;
            };
            let qpack = h3.qpack().clone();
            let handshake = handshake.clone();
            let stream_id = writer.stream_id();
            tracing::trace!(local = ?handshake.local.as_ref().map(qtls::LocalAuthority::name),
                remote = ?handshake.remote.as_ref().map(qtls::RemoteAuthority::name),
                stream_id, paths = ?h3.transport().connection.validated_paths(), "HTTP/3 request validated QUIC paths");
            tokio::spawn(async move {
                if let Err(error) = handle_request(service, writer, reader, qpack, handshake).await
                {
                    tracing::debug!(stream_id, %error, "request exchange failed");
                }
            });
        }
        if let Some(key) = key {
            self.pool.remove_connection(&key, &h3);
        }
    }
}

pub(super) async fn connect(
    key: ConnectionKey,
    on_unreusable: h3x::UnreusableCallback<QuicTransport>,
) -> Result<H3> {
    let network = DhttpNetwork::global()?;
    let identity = key.local.as_ref().map(|endpoint| endpoint.identity.clone());
    let quic = crate::transport::configure_quic(qconn::QuicEndpoint::from(identity))?;
    tracing::trace!(peers = ?key.names(), "outgoing QUIC handshake started");
    let (local, remote, connection) = quic.connect(key.remote.to_string()).await?;
    tracing::trace!(local = ?local.as_ref().map(qtls::LocalAuthority::name), remote = %remote.name(),
        paths = ?connection.validated_paths(), "outgoing QUIC handshake completed");
    let transport = QuicTransport::new(connection, local, Some(remote), h3x::Role::Client)?;
    let h3 = H3::new(transport, h3x::Settings::default(), on_unreusable)?;
    tokio::spawn(network.serve_connection(Some(key), h3.clone()));
    Ok(h3)
}

#[cfg(test)]
#[path = "../../tests/unit/network/connection.rs"]
mod tests;
