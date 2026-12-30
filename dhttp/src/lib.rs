//! HTTP/3 over dquic. Keep the Tokio runtime alive until `shutdown` completes.
pub(crate) mod endpoint;
mod error;
pub(crate) mod network;
pub(crate) mod pool;
pub(crate) mod router;
pub(crate) mod shortcut;

use std::sync::Arc;

pub use dquic::{
    ArcAddrBook, CertificateDer, Endpoint, LocalAuthority, NameServices, RemoteAuthority, Scope,
    Scopes,
};
pub use h3x::{
    Body, BoxError, CancelStream, H3Error, H3ErrorCode, Read, ReadRequest, ReadResponse, Request,
    Response, Settings, StopSending, Trailers, Write, WriteRequest, WriteResponse,
};
pub use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
#[cfg(target_os = "android")]
pub use netwatcher::set_android_context;

pub use endpoint::{ArcH3Endpoint, H3EndpointRegistry, execute, get, load_from, normalize};
pub use error::{Error, Result};
pub use shortcut::Shortcut;

pub const DHTTP_ROOT_CA_DER: &[u8] = include_bytes!("../root.der");

/// Initialize discovery and apply the first interface list before returning.
pub async fn init() -> Result<()> {
    network::Network::global(true).await.map(|_| ())
}

/// Stop listening and release only the bindings owned by dhttp.
pub async fn shutdown() -> Result<()> {
    if let Some(network) = network::Network::global(false).await? {
        network.shutdown().await;
    }
    Ok(())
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

macro_rules! client_method {
    ($name:ident, $method:ident) => {
        fn $name(
            &self,
            url: impl TryInto<Uri> + Send,
        ) -> impl Future<Output = Result<(Request<Write>, Response<Read>)>> + Send {
            self.execute(Method::$method, url)
        }
    };
}

/// Open request streams. Write, flush or shut down the request to send headers.
pub trait ClientAction {
    fn execute(
        &self,
        method: Method,
        url: impl TryInto<Uri> + Send,
    ) -> impl Future<Output = Result<(Request<Write>, Response<Read>)>> + Send;

    client_method!(get, GET);
    client_method!(head, HEAD);
    client_method!(put, PUT);
    client_method!(post, POST);
    client_method!(delete, DELETE);
    client_method!(patch, PATCH);
    client_method!(options, OPTIONS);
    client_method!(trace, TRACE);
    client_method!(query, QUERY);
}

macro_rules! server_method {
    ($name:ident, $method:ident) => {
        fn $name<F, Fut>(&self, api: &str, handle: F) -> Result<()>
        where
            F: Fn(Request<Read>, Response<Write>) -> Fut + Send + Sync + 'static,
            Fut: Future<Output = h3x::Result<()>> + Send + 'static,
        {
            self.route(Method::$method, api, handle)
        }
    };
}

/// Register HTTP handlers without opening a QUIC listener. When both traits
/// are in scope, call `ServerAction::get(&ep, path, handle)` or `ClientAction::get(&ep, url)`.
pub trait ServerAction {
    /// Register or replace the handler for an exact method and path.
    fn route<F, Fut>(&self, method: Method, api: &str, handle: F) -> Result<()>
    where
        F: Fn(Request<Read>, Response<Write>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = h3x::Result<()>> + Send + 'static;

    /// Handle requests that do not match any registered method and path.
    fn fallback<F, Fut>(&self, handle: F) -> Result<()>
    where
        F: Fn(Request<Read>, Response<Write>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = h3x::Result<()>> + Send + 'static;

    server_method!(get, GET);
    server_method!(head, HEAD);
    server_method!(put, PUT);
    server_method!(post, POST);
    server_method!(delete, DELETE);
    server_method!(patch, PATCH);
    server_method!(options, OPTIONS);
    server_method!(trace, TRACE);
    server_method!(query, QUERY);
}
