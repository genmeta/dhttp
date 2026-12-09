//! Decentralized HTTP/3 over dquic and h3x.

mod endpoint;
mod error;
#[cfg(feature = "home")]
pub mod home;
mod interfaces;
#[cfg(feature = "home")]
pub mod ocsp;
mod transport;
mod uri;

/// DER-encoded DHTTP root CA certificate embedded in this build.
pub const DHTTP_ROOT_CA_DER: &[u8] = include_bytes!("../root.der");

pub use dhttp_identity::certificate::OwnerHash;
pub use endpoint::{
    Endpoint, Listener, Request, Streaming, active_bindings, init, refresh, shutdown,
    watch_addresses, watch_bindings,
};
pub use error::{Error, Result};
pub use h3x::{Body, BoxError, ErrorCode as Http3ErrorCode, Trailers};
pub use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
pub use interfaces::NetworkBinding;
pub use qbase::endpoint::Anonymous;
pub use qconn::{Scope, Scopes};
pub use qdns as resolve;
pub use qprotocol::ArcAddrBook as AddressBook;
pub use qtls::{CertificateDer, HandshakeSummary, LocalAuthority, RemoteAuthority};
pub use uri::{expand_uri, normalize_name};

/// Supply an application Context before network initialization on Android.
#[cfg(target_os = "android")]
pub use netwatcher::set_android_context;

pub type BoxFuture<T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T>> + Send + 'static>>;

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod test_support;

#[cfg(all(test, feature = "home"))]
#[path = "../tests/support/ocsp_http.rs"]
mod test_ocsp_http;
