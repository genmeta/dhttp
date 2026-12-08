//! Real H3 DNS bootstrap through an application-supplied global routing resolver.
use std::{
    fmt, fs, io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use dhttp::resolve::{EndpointAddr, Family, Resolve, ResolveFuture, Source};
use dhttp::{Body, Endpoint, HandshakeSummary, RemoteAuthority, Scope};
use futures::{FutureExt, StreamExt};
use http_body_util::{BodyExt, Full};
use qprotocol::Dock;

#[path = "support/credentials.rs"]
mod credentials;
#[path = "support/endpoint.rs"]
mod support_endpoint;

struct ApplicationResolver {
    client: Endpoint,
    origin: http::Uri,
    calls: Arc<AtomicUsize>,
    system_calls: Arc<AtomicUsize>,
}

impl fmt::Debug for ApplicationResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplicationResolver")
            .field("origin", &self.origin)
            .finish()
    }
}

impl fmt::Display for ApplicationResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "H3 lookup through {}", self.origin)
    }
}

impl dhttp::resolve::Publish for ApplicationResolver {
    fn publish<'a>(
        &'a self,
        _: &mut dyn Iterator<Item = dhttp::resolve::EndpointAddr>,
    ) -> dhttp::resolve::PublishFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

impl Resolve for ApplicationResolver {
    fn lookup<'a>(
        &'a self,
        hostname: &'a str,
        servname: &'a str,
        family: Option<Family>,
    ) -> ResolveFuture<'a> {
        async move {
            if !hostname.ends_with(dhttp_identity::name::DhttpName::SUFFIX) {
                self.system_calls.fetch_add(1, Ordering::SeqCst);
                return dhttp::resolve::SystemDNS
                    .lookup(hostname, servname, family)
                    .await;
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            if hostname != "server.dhttp.net" {
                return Err(io::Error::other(
                    "bootstrap origin re-entered the injected resolver",
                ));
            }
            let response = self
                .client
                .get(self.origin.clone())
                .await
                .map_err(io::Error::other)?;
            assert_eq!(response.status(), http::StatusCode::OK);
            assert_eq!(
                response
                    .extensions()
                    .get::<RemoteAuthority>()
                    .unwrap()
                    .name(),
                "localhost"
            );
            let body = response
                .into_body()
                .collect()
                .await
                .map_err(io::Error::other)?
                .to_bytes();
            let address = std::str::from_utf8(&body).unwrap().parse().unwrap();
            Ok(futures::stream::iter([(
                Source::Doh {
                    url: Arc::from(self.origin.to_string()),
                },
                EndpointAddr::direct(address),
            )])
            .boxed())
        }
        .boxed()
    }
}

#[tokio::test]
#[ignore = "requires OpenSSL and local UDP socket permission"]
async fn global_resolver_bootstraps_h3_lookup_and_keeps_origin_ports() {
    let root = std::env::temp_dir().join(format!("dhttp-dns-bootstrap-{}", std::process::id()));
    let _files = scopeguard::guard(root.clone(), |root| {
        let _ = fs::remove_dir_all(root);
    });
    credentials::generate(
        &root,
        &[
            ("origin", "localhost"),
            ("client", "client.dhttp.net"),
            ("server", "server.dhttp.net"),
        ],
    );
    dhttp::init().await.unwrap();
    let ca = fs::read(root.join("ca.crt")).unwrap();
    qtls::RootCerts::set(
        rustls_pemfile::certs(&mut ca.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
    )
    .unwrap();

    let sockets: Vec<_> = (0..3)
        .map(|_| {
            Dock::global()
                .ephemeral_socket("127.0.0.1:0".parse().unwrap())
                .unwrap()
        })
        .collect();
    let addresses: Vec<_> = sockets
        .iter()
        .map(|binding| binding.socket().address())
        .collect();
    let origin = Endpoint::from(support_endpoint::load_identity(
        &root.join("origin"),
        "localhost",
    ));
    let server = Endpoint::from(support_endpoint::load_identity(
        &root.join("server"),
        "server.dhttp.net",
    ));
    let client = Endpoint::from(support_endpoint::load_identity(
        &root.join("client"),
        "client.dhttp.net",
    ));
    let peer = addresses[2].to_string();
    let _origin_listener = origin
        .listen(
            Scope::Loopback.into(),
            tower::service_fn(move |request: http::Request<Body>| {
                let peer = peer.clone();
                async move {
                    let handshake = request.extensions().get::<HandshakeSummary>().unwrap();
                    assert_eq!(handshake.local.as_ref().unwrap().name(), "localhost");
                    assert_eq!(
                        handshake.remote.as_ref().unwrap().name(),
                        "client.dhttp.net"
                    );
                    let body = if request.uri().path() == "/lookup" {
                        peer
                    } else {
                        request.uri().to_string()
                    };
                    Ok::<_, dhttp::BoxError>(http::Response::new(Full::new(Bytes::from(body))))
                }
            }),
        )
        .unwrap();
    let _server_listener = server
        .listen(
            Scope::Loopback.into(),
            tower::service_fn(|_: http::Request<Body>| async {
                Ok::<_, dhttp::BoxError>(http::Response::new(Full::new(Bytes::from_static(
                    b"discovered",
                ))))
            }),
        )
        .unwrap();

    let calls = Arc::new(AtomicUsize::new(0));
    let system_calls = Arc::new(AtomicUsize::new(0));
    dhttp::resolve::NameService::add(Arc::new(ApplicationResolver {
        client: client.clone(),
        origin: format!("https://localhost:{}/lookup", addresses[0].port())
            .parse()
            .unwrap(),
        calls: calls.clone(),
        system_calls: system_calls.clone(),
    }));

    let response = tokio::time::timeout(
        Duration::from_secs(10),
        client.get("https://server~/resource".parse().unwrap()),
    )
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
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "discovered"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(system_calls.load(Ordering::SeqCst), 1);

    for address in &addresses[..2] {
        let uri = format!("https://localhost:{}/origin", address.port());
        let response =
            tokio::time::timeout(Duration::from_secs(5), client.get(uri.parse().unwrap()))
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
            "localhost"
        );
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            uri
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(system_calls.load(Ordering::SeqCst), 2);
}
