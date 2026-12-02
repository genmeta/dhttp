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
use dhttp::{Body, DhttpNetwork, Endpoint, HandshakeSummary, RemoteAuthority, Scope};
use futures::{FutureExt, StreamExt};
use http_body_util::{BodyExt, Full};
use qprotocol::Dock;
use tokio::io::AsyncWriteExt;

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
            assert!(matches!(name, "server.dhttp.net" | "wrong.dhttp.net"));
            assert!(family.is_none());
            Ok(futures::stream::iter([(Source::System, self.0)]).boxed())
        }
        .boxed()
    }
}

#[path = "support/credentials.rs"]
mod credentials;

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
    // This binary has one test; set the home before spawning network tasks.
    unsafe { std::env::set_var("DHTTP_HOME", &root) };

    // Give the in-process server a distinct UDP address so discovery creates a real path.
    let peer = Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = EndpointAddr::direct(peer.socket().local_addr().unwrap());
    DhttpNetwork::init().await.unwrap();
    // Sources can be registered independently of network startup.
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
    assert!(
        qconn::ServerRegistry::global()
            .get(Some("client.dhttp.net"))
            .is_none()
    );

    let server = Endpoint::load("SERVER").await.unwrap();
    assert_eq!(server.name(), "server.dhttp.net");
    // Listening must use the credentials retained by Endpoint::load.
    let loaded_authority = server.local_authority().unwrap();
    let renewed = root.join("renewed/server");
    fs::create_dir(root.join("renewed")).unwrap();
    fs::rename(root.join("server"), &renewed).unwrap();
    assert_eq!(
        server.local_authority().unwrap().certificates(),
        loaded_authority.certificates()
    );
    let listening = tokio::spawn({
        let server = server.clone();
        async move {
            server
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
                            // Exceed both old transport defaults (20s client / 30s server)
                            // with no response bytes or application heartbeat requests.
                            tokio::time::sleep(Duration::from_secs(35)).await;
                        }
                        Ok::<_, dhttp::BoxError>(http::Response::new(Full::new(bytes)))
                    }),
                )
                .await
                .unwrap()
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        while qconn::ServerRegistry::global()
            .get(Some("server.dhttp.net"))
            .is_none()
        {
            assert!(
                !listening.is_finished(),
                "listener exited before registration"
            );
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let previous_registration = Arc::downgrade(
        &qconn::ServerRegistry::global()
            .get(Some(server.name()))
            .unwrap(),
    );
    let server = server.reload_from(&renewed).await.unwrap();
    assert!(
        previous_registration.upgrade().is_none(),
        "staple reload must release the old TLS registration"
    );

    let client = Endpoint::load("client").await.unwrap();
    let same_name = Endpoint::load("client").await.unwrap();
    // A fresh connection and later listeners must also use the loaded credentials.
    fs::remove_dir_all(root.join("client")).unwrap();
    assert!(matches!(
        Endpoint::load("client").await,
        Err(dhttp::Error::Home { .. })
    ));
    let payload = Bytes::from(vec![0x5a; 96 * 1024]);
    for same_name in [&client, &same_name] {
        let response = tokio::time::timeout(Duration::from_secs(10), async {
            let (mut request, response) = same_name
                .post("https://server~/echo".parse().unwrap())
                .body(dhttp::WndBuf::new(64 * 1024))
                .await?;
            let middle = payload.len() / 2;
            request.write_all(&payload[..middle]).await?;
            // Wake recovery must retain both the live upload and its pooled connection.
            DhttpNetwork::global()?.resume().await?;
            request.write_all(&payload[middle..]).await?;
            request.shutdown().await?;
            response.await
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
        let echoed = tokio::time::timeout(Duration::from_secs(10), response.into_body().collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes();
        assert_eq!(echoed, payload);
    }
    assert_eq!(
        resolutions.load(Ordering::SeqCst),
        1,
        "same-name handles must reuse the connection"
    );
    let client_listener = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .listen(
                    Scope::Loopback.into(),
                    tower::service_fn(|request: http::Request<Body>| async move {
                        let handshake = request.extensions().get::<HandshakeSummary>().unwrap();
                        assert_eq!(handshake.alpn.as_deref(), Some(b"h3".as_slice()));
                        assert_eq!(handshake.local.as_ref().unwrap().name(), "client.dhttp.net");
                        assert_eq!(
                            handshake.remote.as_ref().unwrap().name(),
                            "server.dhttp.net"
                        );
                        Ok::<_, dhttp::BoxError>(http::Response::new(Full::new(
                            Bytes::from_static(b"reverse"),
                        )))
                    }),
                )
                .await
                .unwrap()
                .await
        }
    });
    wait_listener("client.dhttp.net").await;
    // Anonymous requests work without either local identity directory.
    let anonymous_body = dhttp::WndBuf::new(64 * 1024);
    anonymous_body
        .write_bytes(Bytes::from_static(b"anonymous"))
        .await
        .unwrap();
    for request in [
        dhttp::Anonymous
            .post("https://server~/anonymous".parse().unwrap())
            .write(b"anonymous"),
        dhttp::Anonymous.from_request(
            http::Request::builder()
                .method("POST")
                .uri("https://server~/anonymous")
                .body(anonymous_body)
                .unwrap(),
        ),
    ] {
        let response = tokio::time::timeout(Duration::from_secs(3), async {
            let (mut request, response) = request.await?;
            request.shutdown().await?;
            response.await
        })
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
    assert_eq!(
        resolutions.load(Ordering::SeqCst),
        2,
        "anonymous requests need a distinct reusable connection"
    );
    let (named, anonymous) = tokio::time::timeout(Duration::from_secs(45), async {
        tokio::join!(
            async { client.get("https://server~/slow".parse().unwrap()).await },
            async {
                dhttp::Anonymous
                    .get("https://server~/anonymous-slow".parse().unwrap())
                    .await
            },
        )
    })
    .await
    .expect("silent handlers must finish within the application deadline");
    for response in [named.unwrap(), anonymous.unwrap()] {
        assert_eq!(response.status(), http::StatusCode::OK);
        assert!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
    }
    assert_eq!(
        resolutions.load(Ordering::SeqCst),
        2,
        "silent responses must use the original connections"
    );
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

    listening.abort();
    let _ = listening.await;
    let rejected = tokio::time::timeout(
        Duration::from_secs(3),
        client.get("https://server~/stopped".parse().unwrap()),
    )
    .await
    .expect("a stopped listener must reject the stream promptly");
    assert!(rejected.is_err());
    // The server's outgoing requests still use this connection after its listener stops.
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
    let (started, mut pending) = tokio::sync::mpsc::unbounded_channel();
    let replacement = tokio::spawn(async move {
        server
            .listen(
                Scope::Loopback.into(),
                tower::service_fn(move |request: http::Request<Body>| {
                    let started = started.clone();
                    async move {
                        if request.uri().path() == "/during-wake" {
                            started.send(())?;
                            let body = request.into_body().collect().await?.to_bytes();
                            return Ok(http::Response::new(Full::new(body)));
                        }
                        Ok::<_, dhttp::BoxError>(http::Response::new(Full::new(
                            Bytes::from_static(b"replacement"),
                        )))
                    }
                }),
            )
            .await
            .unwrap()
            .await
    });
    wait_listener("server.dhttp.net").await;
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
    assert_eq!(
        resolutions.load(Ordering::SeqCst),
        2,
        "bidirectional requests and listener replacement must reuse the named connection"
    );
    // Keep named and anonymous exchanges open until a confirmed system wake.
    let uri: dhttp::Uri = "https://server~/during-wake".parse().unwrap();
    let (mut named_writer, named_response) =
        client.post(uri.clone()).write("partial").await.unwrap();
    let (mut anonymous_writer, anonymous_response) =
        dhttp::Anonymous.post(uri).write("partial").await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        assert!(pending.recv().await.is_some());
        assert!(pending.recv().await.is_some());
    })
    .await
    .unwrap();
    DhttpNetwork::global()
        .unwrap()
        .restart_after_wake()
        .await
        .unwrap();
    let (named, anonymous) = tokio::time::timeout(Duration::from_secs(3), async {
        for writer in [&mut named_writer, &mut anonymous_writer] {
            writer.write_all(b"-complete").await.unwrap();
            writer.shutdown().await.unwrap();
        }
        tokio::join!(named_response, anonymous_response)
    })
    .await
    .unwrap();
    for response in [named.unwrap(), anonymous.unwrap()] {
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "partial-complete"
        );
    }
    let next = tokio::time::timeout(
        Duration::from_secs(5),
        client.get("https://server~/after-wake".parse().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        next.into_body().collect().await.unwrap().to_bytes(),
        "replacement"
    );
    assert_eq!(
        resolutions.load(Ordering::SeqCst),
        2,
        "foreground refresh reuses the healthy connection"
    );
    // An anonymous client still rejects a peer without credentials for the target name.
    let wrong = Endpoint::load("wrong").await.unwrap();
    let wrong_listener = tokio::spawn(async move {
        wrong
            .listen(
                Scope::Loopback.into(),
                tower::service_fn(|_: http::Request<Body>| async {
                    Ok::<_, dhttp::BoxError>(http::Response::new(Body::default()))
                }),
            )
            .await
            .unwrap()
            .await
    });
    let _wrong = scopeguard::guard(wrong_listener, |task| task.abort());
    wait_listener("wrong.dhttp.net").await;
    let wrong_peer = tokio::time::timeout(
        Duration::from_secs(3),
        dhttp::Anonymous.get("https://wrong~/anonymous".parse().unwrap()),
    )
    .await
    .expect("an invalid server certificate must fail promptly");
    assert!(wrong_peer.is_err());
    replacement.abort();
    let _ = replacement.await;
    client_listener.abort();
    let _ = client_listener.await;
    assert!(
        qconn::ServerRegistry::global()
            .get(Some("server.dhttp.net"))
            .is_none()
    );
    assert!(!Dock::global().is_empty());
}

async fn wait_listener(name: &str) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while qconn::ServerRegistry::global().get(Some(name)).is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
