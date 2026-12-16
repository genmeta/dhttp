//! Real UDP/TLS coverage; run explicitly on hosts with OpenSSL and socket permission.
use std::{
    fmt, fs,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use dhttp::resolve::{EndpointAddr, Family, Resolve, ResolveFuture, Source};
use dhttp::{Anonymous, Body, Endpoint, HandshakeSummary, RemoteAuthority, Scope};
use futures::{FutureExt, StreamExt};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody};
use qprotocol::Dock;
use tokio::sync::mpsc;

#[path = "support/credentials.rs"]
mod credentials;
#[path = "support/endpoint.rs"]
mod support_endpoint;

#[derive(Debug)]
struct PeerResolver(EndpointAddr, Arc<AtomicUsize>);

impl fmt::Display for PeerResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("local QUIC integration peer")
    }
}

impl dhttp::resolve::Publish for PeerResolver {
    fn publish<'a>(
        &'a self,
        _: &mut dyn Iterator<Item = dhttp::resolve::EndpointAddr>,
    ) -> dhttp::resolve::PublishFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

impl Resolve for PeerResolver {
    fn lookup<'a>(
        &'a self,
        name: &'a str,
        _: &'a str,
        family: Option<Family>,
    ) -> ResolveFuture<'a> {
        async move {
            self.1.fetch_add(1, Ordering::SeqCst);
            assert!(matches!(
                name,
                "server.dhttp.net" | "client.dhttp.net" | "wrong.dhttp.net"
            ));
            assert!(family.is_none());
            Ok(futures::stream::iter([(Source::System, self.0)]).boxed())
        }
        .boxed()
    }
}

#[tokio::test]
#[ignore = "requires OpenSSL and local UDP socket permission"]
async fn injected_resolver_drives_authenticated_http3_over_udp() {
    let root = std::env::temp_dir().join(format!("dhttp-quic-roundtrip-{}", std::process::id()));
    let _home = scopeguard::guard(root.clone(), |root| {
        let _ = fs::remove_dir_all(root);
    });
    credentials::generate(
        &root,
        &[
            ("server", "server.dhttp.net"),
            ("client", "client.dhttp.net"),
            ("wrong", "server.dhttp.net"),
        ],
    );

    let peer = Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = EndpointAddr::direct(peer.socket().address());
    dhttp::init().await.unwrap();

    let resolutions = Arc::new(AtomicUsize::new(0));
    dhttp::resolve::NameService::add(Arc::new(PeerResolver(address, resolutions.clone())));
    let ca = fs::read(root.join("ca.crt")).unwrap();
    qtls::RootCerts::set(
        rustls_pemfile::certs(&mut ca.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
    )
    .unwrap();
    assert!(!Dock::global().is_empty());

    let server = Endpoint::from(support_endpoint::load_identity(
        &root.join("server"),
        "server.dhttp.net",
    ));
    let server_listener = server
        .listen(
            Scope::Loopback.into(),
            tower::service_fn(|request: http::Request<Body>| async move {
                let handshake = request.extensions().get::<HandshakeSummary>().unwrap();
                assert_eq!(handshake.alpn.as_deref(), Some(b"h3".as_slice()));
                assert_eq!(handshake.local.as_ref().unwrap().name(), "server.dhttp.net");
                if request.uri().path().starts_with("/anonymous") {
                    assert!(handshake.remote.is_none());
                } else {
                    assert_eq!(
                        handshake.remote.as_ref().unwrap().name(),
                        "client.dhttp.net"
                    );
                }
                let slow = matches!(request.uri().path(), "/slow" | "/anonymous-slow");
                let bytes = request.into_body().collect().await?.to_bytes();
                if slow {
                    tokio::time::sleep(Duration::from_secs(35)).await;
                }
                Ok::<_, dhttp::BoxError>(http::Response::new(Full::new(bytes)))
            }),
        )
        .unwrap();

    // Hot-reload OCSP staple in memory and verify old TLS registration is released.
    let previous_registration =
        Arc::downgrade(&qconn::ServerRegistry::global().get(server.name()).unwrap());
    let refreshed_identity =
        support_endpoint::load_identity(&root.join("server"), "server.dhttp.net");
    let held_endpoint = server.clone();
    let server = server.replace_identity(refreshed_identity.clone()).unwrap();
    assert!(Arc::ptr_eq(
        &held_endpoint.identity().unwrap(),
        &refreshed_identity
    ));
    assert!(
        previous_registration.upgrade().is_none(),
        "staple reload must release the old TLS registration"
    );

    let client = Endpoint::from(support_endpoint::load_identity(
        &root.join("client"),
        "client.dhttp.net",
    ));
    let same_name = Endpoint::from(support_endpoint::load_identity(
        &root.join("client"),
        "client.dhttp.net",
    ));

    // Streaming upload across refresh() preserves both the upload stream and pooled connection.
    let payload = Bytes::from(vec![0x5a; 96 * 1024]);
    for handle in [&client, &same_name] {
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(4);
        let body = StreamBody::new(tokio_stream_from_rx(rx));
        let response = tokio::time::timeout(Duration::from_secs(10), async {
            let (upload, response) = handle
                .post("https://server~/echo".parse().unwrap())
                .body(body)
                .await?;
            let feed = async {
                let middle = payload.len() / 2;
                tx.send(Ok(Frame::data(payload.slice(..middle))))
                    .await
                    .unwrap();
                dhttp::refresh().await?;
                tx.send(Ok(Frame::data(payload.slice(middle..))))
                    .await
                    .unwrap();
                drop(tx);
                Ok::<_, dhttp::Error>(())
            };
            let ((), (), response) = tokio::try_join!(feed, upload, response)?;
            Ok::<_, dhttp::Error>(response)
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(
            response
                .extensions()
                .get::<RemoteAuthority>()
                .unwrap()
                .name(),
            "server.dhttp.net"
        );
        let echoed = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(echoed, payload);
    }
    assert_eq!(resolutions.load(Ordering::SeqCst), 1);

    // An inbound connection from a named client must not pollute the server's outbound pool.
    let unlistening = tokio::time::timeout(
        Duration::from_secs(3),
        server.get("https://client~/before-listen".parse().unwrap()),
    )
    .await
    .unwrap();
    assert!(unlistening.is_err());
    assert_eq!(resolutions.load(Ordering::SeqCst), 2);

    // Client starts listening; server dials its own outbound connection to client.
    let _client_listener = client
        .listen(
            Scope::Loopback.into(),
            tower::service_fn(|request: http::Request<Body>| async move {
                let handshake = request.extensions().get::<HandshakeSummary>().unwrap();
                assert_eq!(handshake.local.as_ref().unwrap().name(), "client.dhttp.net");
                assert_eq!(
                    handshake.remote.as_ref().unwrap().name(),
                    "server.dhttp.net"
                );
                Ok::<_, dhttp::BoxError>(http::Response::new(Full::new(Bytes::from_static(
                    b"reverse",
                ))))
            }),
        )
        .unwrap();

    // Anonymous requests reuse their own connection.
    for anonymous in [Endpoint::anonymous(), Endpoint::from(Anonymous)] {
        let response = tokio::time::timeout(
            Duration::from_secs(3),
            anonymous
                .post("https://server~/anonymous".parse().unwrap())
                .bytes("anonymous"),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            response
                .extensions()
                .get::<RemoteAuthority>()
                .unwrap()
                .name(),
            "server.dhttp.net"
        );
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "anonymous"
        );
    }
    assert_eq!(resolutions.load(Ordering::SeqCst), 3);

    // Outbound request from server to client dials independently instead of reusing client's inbound connection.
    let reverse = tokio::time::timeout(
        Duration::from_secs(3),
        server.get("https://client~/reverse".parse().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        reverse.into_body().collect().await.unwrap().to_bytes(),
        "reverse"
    );
    assert_eq!(resolutions.load(Ordering::SeqCst), 4);

    // Stopping server listener rejects new inbound streams while keeping server's outbound requests working.
    drop(server_listener);
    let rejected = tokio::time::timeout(
        Duration::from_secs(3),
        client.get("https://server~/stopped".parse().unwrap()),
    )
    .await
    .unwrap();
    assert!(rejected.is_err());

    let reverse = tokio::time::timeout(
        Duration::from_secs(3),
        server.get("https://client~/still-open".parse().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        reverse.into_body().collect().await.unwrap().to_bytes(),
        "reverse"
    );

    // Re-listening serves new requests over the existing named connection.
    let _replacement = server
        .listen(
            Scope::Loopback.into(),
            tower::service_fn(|_: http::Request<Body>| async {
                Ok::<_, dhttp::BoxError>(http::Response::new(Full::new(Bytes::from_static(
                    b"replacement",
                ))))
            }),
        )
        .unwrap();
    let resumed = tokio::time::timeout(
        Duration::from_secs(3),
        client.get("https://server~/resumed".parse().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        resumed.into_body().collect().await.unwrap().to_bytes(),
        "replacement"
    );
    assert_eq!(resolutions.load(Ordering::SeqCst), 4);

    // Anonymous client still rejects wrong server certificate.
    let wrong = Endpoint::from(support_endpoint::load_identity(
        &root.join("wrong"),
        "wrong.dhttp.net",
    ));
    let _wrong_listener = wrong
        .listen(
            Scope::Loopback.into(),
            tower::service_fn(|_: http::Request<Body>| async {
                Ok::<_, dhttp::BoxError>(http::Response::new(Body::default()))
            }),
        )
        .unwrap();
    let wrong_peer = tokio::time::timeout(
        Duration::from_secs(3),
        Endpoint::anonymous().get("https://wrong~/anonymous".parse().unwrap()),
    )
    .await
    .unwrap();
    assert!(wrong_peer.is_err());

    dhttp::shutdown().await.unwrap();
    dhttp::shutdown().await.unwrap();
    assert!(matches!(
        client.get("https://server~/stopped".parse().unwrap()).await,
        Err(dhttp::Error::Io(error)) if error.kind() == std::io::ErrorKind::NotConnected
    ));
    assert!(
        qconn::ServerRegistry::global()
            .get(Some("server.dhttp.net"))
            .is_none()
    );
}

fn tokio_stream_from_rx<T>(
    mut rx: mpsc::Receiver<T>,
) -> impl futures::Stream<Item = T> + Send + 'static
where
    T: Send + 'static,
{
    async_stream::stream! {
        while let Some(item) = rx.recv().await {
            yield item;
        }
    }
}
