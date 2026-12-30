//! HTTP/3 over dquic. Initialize the network on the process's long-lived Tokio runtime.
pub(crate) mod endpoint;
mod error;
pub(crate) mod ipv6;
pub(crate) mod network;
pub(crate) mod pool;
pub(crate) mod router;
pub(crate) mod shortcut;

use std::sync::Arc;

pub use dquic::{
    ArcAddrBook, CertificateDer, Endpoint, LocalAuthority, NameServices, RemoteAuthority, Scope,
    Scopes, ddns::DhttpNameExt,
};
pub use h3x::{
    Body, BoxError, CancelStream, H3Error, H3ErrorCode, Read, ReadRequest, ReadResponse, Request,
    Response, Settings, StopSending, Trailers, Write, WriteRequest, WriteResponse,
};
pub use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
#[cfg(target_os = "android")]
pub use netwatcher::set_android_context;

pub use endpoint::{
    ArcH3Endpoint, ClientAction, H3EndpointRegistry, ServerAction, execute, get, load_from,
};
pub use error::{Error, Result};
pub use shortcut::Shortcut;

pub const DHTTP_ROOT_CA_DER: &[u8] = include_bytes!("../root.der");

/// Initialize discovery and apply the first interface list before returning.
pub async fn init() -> Result<()> {
    network::Network::global().await.map(|_| ())
}

/// Load credentials and accept incoming QUIC connections for this name.
pub trait EndpointExt: Sized {
    fn load(name: &str) -> impl Future<Output = Result<Arc<Self>>> + Send;

    /// Start or replace the listener. Scopes apply to incoming QUIC connections.
    /// Peers on outbound connections can already call registered HTTP routes.
    fn listen(
        self: &Arc<Self>,
        scopes: impl Into<Scopes> + Send,
    ) -> impl Future<Output = Result<()>> + Send;
}
