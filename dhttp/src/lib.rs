//! HTTP/3 over dquic. Initialize the network on the process's long-lived Tokio runtime.
pub(crate) mod endpoint;
mod error;
pub(crate) mod network;
pub(crate) mod pool;
pub(crate) mod router;
pub(crate) mod shortcut;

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

pub use endpoint::{ArcH3Endpoint, ClientAction, H3EndpointRegistry, Load, ServerAction};
pub use error::{Error, Result};
pub use shortcut::Shortcut;

/// STUN host and port selected at build time by `DHTTP_BOOTSTRAP_URL`.
pub const DHTTP_BOOTSTRAP_AUTHORITY: &str = env!("DHTTP_BOOTSTRAP_AUTHORITY");

/// DHTTP root certificate selected at build time by `DHTTP_ROOT_CA_PEM`.
pub const DHTTP_ROOT_CA_DER: &[u8] = include_bytes!(env!("DHTTP_ROOT_CA_DER_PATH"));

/// Initialize discovery and apply the first interface list before returning.
pub async fn init() -> Result<()> {
    network::Network::global().await.map(|_| ())
}
