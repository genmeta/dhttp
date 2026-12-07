#[path = "support/network.rs"]
mod network;
#[path = "support/endpoint.rs"]
mod support_endpoint;

use std::{
    convert::Infallible,
    future::{Ready, ready},
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use dhttp::{Body, Endpoint, Error, Scope};
use http_body_util::Empty;
use tower_service::Service;

#[derive(Clone)]
struct EmptyApp;

impl Service<http::Request<Body>> for EmptyApp {
    type Response = http::Response<Empty<Bytes>>;
    type Error = Infallible;
    type Future = Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: http::Request<Body>) -> Self::Future {
        ready(Ok(http::Response::new(Empty::new())))
    }
}

#[tokio::test(flavor = "current_thread")]
async fn listener_registers_synchronously_and_releases_on_drop() {
    let endpoint = Endpoint::from(support_endpoint::self_signed("test.dhttp.net"));
    let other = Endpoint::from(support_endpoint::self_signed("other.dhttp.net"));
    assert_eq!(endpoint.name(), Some("test.dhttp.net"));

    dhttp::init().await.unwrap();
    let endpoints = network::loopback_endpoints();
    assert!(!endpoints.is_empty());

    let listener = endpoint.listen(Scope::Loopback.into(), EmptyApp).unwrap();
    assert!(
        qconn::ServerRegistry::global()
            .get(endpoint.name())
            .is_some()
    );
    drop(listener);
    assert!(
        qconn::ServerRegistry::global()
            .get(endpoint.name())
            .is_none()
    );

    let listener = endpoint.listen(Scope::Loopback.into(), EmptyApp).unwrap();
    let other_listener = other
        .listen(Scope::Internal | Scope::External, EmptyApp)
        .unwrap();

    let first = qconn::ServerRegistry::global()
        .get(endpoint.name())
        .unwrap();
    let second = qconn::ServerRegistry::global().get(other.name()).unwrap();
    for entry in [&first, &second] {
        assert_eq!(
            entry
                .server_parameters
                .get::<Duration>(qbase::param::ParameterId::MaxIdleTimeout),
            Duration::from_secs(5 * 60),
        );
    }

    // Rejecting an unsupported ALPN at the H3 boundary must preserve the listener.
    let parameters = qbase::param::ArcParameters::new(
        qbase::role::Role::Server,
        std::sync::Arc::new(qbase::param::ClientParameters::default()),
        std::sync::Arc::new(qbase::param::ServerParameters::default()),
    );
    let streams = qconn::DataStreams::new(
        parameters,
        Box::new(qbase::sid::handy::DemandConcurrency),
        qconn::ArcReliableFrames::with_capacity(0),
        Default::default(),
    );
    let connection = qconn::ArcConnection::new(
        Bytes::from_static(b"h2"),
        streams,
        qtransport::terminate::ArcTerminator::no_error(),
    );
    (first.accept_cb)((
        None,
        endpoint.local_authority().unwrap().unwrap(),
        connection,
    ));
    assert!(std::sync::Arc::ptr_eq(
        &first,
        &qconn::ServerRegistry::global()
            .get(endpoint.name())
            .unwrap()
    ));

    assert!(first.scopes.contains(Scope::Loopback));
    assert!(!first.scopes.contains(Scope::External));
    assert!(second.scopes.contains(Scope::External));
    assert!(second.scopes.contains(Scope::Internal));
    assert!(!second.scopes.contains(Scope::Loopback));

    assert!(matches!(
        endpoint.listen(Scope::External.into(), EmptyApp),
        Err(Error::AlreadyListening(_))
    ));
    let separate = Endpoint::from(support_endpoint::self_signed("test.dhttp.net"));
    assert!(matches!(
        separate.listen(Scope::External.into(), EmptyApp),
        Err(Error::AlreadyListening(_))
    ));

    drop(listener);
    assert!(
        qconn::ServerRegistry::global()
            .get(endpoint.name())
            .is_none()
    );
    drop(other_listener);
    assert!(qconn::ServerRegistry::global().get(other.name()).is_none());

    assert_eq!(
        network::loopback_endpoints(),
        endpoints,
        "listener cleanup must preserve sockets used by outgoing connections"
    );
    assert!(!qprotocol::Dock::global().is_empty());
}
