#[path = "../support/endpoint.rs"]
mod support_endpoint;
#[path = "../support/transport.rs"]
mod transport;

use super::*;
use bytes::Bytes;
use http_body::Frame;
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use qdns::Publish;

#[tokio::test]
async fn address_observer_notifies_only_when_the_address_set_changes() {
    let (sender, mut receiver) = watch::channel(Arc::from([]));
    let observer = AddressObserver(sender);
    let [first, second] = ["127.0.0.1:4433", "127.0.0.2:4433"]
        .map(|address| qdns::EndpointAddr::direct(address.parse().unwrap()));

    observer.publish(&mut [].into_iter()).await.unwrap();
    assert!(!receiver.has_changed().unwrap());

    observer
        .publish(&mut [first, second].into_iter())
        .await
        .unwrap();
    assert!(receiver.has_changed().unwrap());
    assert_eq!(receiver.borrow_and_update().as_ref(), &[first, second]);

    observer
        .publish(&mut [second, first, second].into_iter())
        .await
        .unwrap();
    assert!(!receiver.has_changed().unwrap());

    observer.publish(&mut [second].into_iter()).await.unwrap();
    assert!(receiver.has_changed().unwrap());
    assert_eq!(receiver.borrow_and_update().as_ref(), &[second]);

    observer.publish(&mut [].into_iter()).await.unwrap();
    assert!(receiver.has_changed().unwrap());
    assert!(receiver.borrow_and_update().is_empty());
}

fn service<F, Fut, B>(f: F) -> BoxService
where
    F: Fn(http::Request<Body>) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = std::result::Result<http::Response<B>, BoxError>>
        + Send
        + 'static,
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    tower::service_fn(f)
        .map_response(|res| res.map(|body| body.map_err(Into::into).boxed_unsync()))
        .boxed_clone()
}

fn handshake(local_name: Option<&str>) -> Arc<qtls::HandshakeSummary> {
    let local = local_name.map(|name| {
        let identity = support_endpoint::self_signed(name);
        Endpoint::from(identity).local_authority().unwrap().unwrap()
    });
    Arc::new(qtls::HandshakeSummary {
        alpn: Some(Bytes::from_static(h3x::ALPN)),
        local,
        remote: None,
    })
}

#[test]
fn embedded_root_ca_der_is_accepted_by_qtls() {
    qtls::RootCerts::set([DHTTP_ROOT_CA_DER.to_vec().into()]).unwrap();
}

#[test]
fn anonymous_endpoint_matches_dquic_conventions_and_cannot_listen() {
    let anon = Endpoint::anonymous();
    assert!(anon.name().is_none());
    assert!(anon.identity().is_none());
    assert!(anon.local_authority().unwrap().is_none());
    let from_marker: Endpoint = Anonymous.into();
    assert!(from_marker.name().is_none());
    assert!(matches!(
        anon.listen(
            qconn::Scope::Loopback.into(),
            service(|_: http::Request<Body>| async {
                Ok(http::Response::new(Empty::<Bytes>::new()))
            }),
        ),
        Err(Error::InvalidRequest(_))
    ));
}

#[test]
fn same_names_reuse_pool_entry_and_ports_remain_distinct() {
    let alice = || Endpoint::from(support_endpoint::self_signed("alice.dhttp.net"));
    let key = |local, remote: &str| ConnectionKey {
        local,
        remote: Arc::from(remote),
    };
    let named = key(alice(), "bob.dhttp.net");
    let same_name = key(alice(), "bob.dhttp.net");
    assert!(named == same_name);
    let hash = |key: &ConnectionKey| {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        key.hash(&mut hasher);
        hasher.finish()
    };
    assert_eq!(hash(&named), hash(&same_name));
    assert!(named != key(Endpoint::from(Anonymous), "bob.dhttp.net"));
    assert!(key(alice(), "ddns.genmeta.net:4433") != key(alice(), "ddns.genmeta.net:8443"));
}

#[tokio::test]
async fn handle_request_expands_authority_passes_handshake_and_streams_trailers() {
    let (client, server) = transport::connection_pair();
    let app = service(|req: http::Request<Body>| async move {
        assert_eq!(req.uri().to_string(), "https://alice.dhttp.net/echo?a=1");
        let hs = req.extensions().get::<qtls::HandshakeSummary>().unwrap();
        assert_eq!(hs.local.as_ref().unwrap().name(), "alice.dhttp.net");
        let collected = req.into_body().collect().await?;
        let trailers = collected.trailers().cloned();
        let mut res_body = vec![Ok::<_, BoxError>(Frame::data(collected.to_bytes()))];
        if let Some(trailers) = trailers {
            res_body.push(Ok(Frame::trailers(trailers)));
        }
        Ok(http::Response::new(StreamBody::new(futures::stream::iter(
            res_body,
        ))))
    });
    let summary = handshake(Some("alice.dhttp.net"));
    let serving = tokio::spawn(async move {
        let (writer, reader) = server.accept_bi().await.unwrap();
        handle_request(app, writer, reader, server.qpack().clone(), summary)
            .await
            .unwrap();
    });

    let (writer, reader) = client.open_bi().await.unwrap();
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-trailer", http::HeaderValue::from_static("done"));
    let body = StreamBody::new(futures::stream::iter([
        Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from_static(b"hello"))),
        Ok(Frame::trailers(trailers)),
    ]));
    let req = http::Request::post("https://~/echo?a=1")
        .body(body)
        .unwrap();
    let qpack = client.qpack().clone();
    let (_, response) = tokio::try_join!(
        writer.write_request(req, qpack.clone()),
        reader.read_response(http::Method::POST, qpack),
    )
    .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let collected = response.into_body().collect().await.unwrap();
    let trailers = collected.trailers().cloned();
    assert_eq!(collected.to_bytes(), Bytes::from_static(b"hello"));
    assert_eq!(trailers.unwrap().get("x-trailer").unwrap(), "done");
    serving.await.unwrap();
}

#[tokio::test]
async fn handle_request_returns_421_for_mismatched_or_missing_authority() {
    for bad_uri in [
        "https://other.dhttp.net/x",
        "http://alice.dhttp.net/x",
        "https://user@alice.dhttp.net/x",
        "/relative",
    ] {
        let (client, server) = transport::connection_pair();
        let app = service(|_: http::Request<Body>| async move {
            panic!("handler must not run for misdirected request");
            #[allow(unreachable_code)]
            Ok(http::Response::new(Empty::<Bytes>::new()))
        });
        let summary = handshake(Some("alice.dhttp.net"));
        let serving = tokio::spawn(async move {
            let (writer, reader) = server.accept_bi().await.unwrap();
            handle_request(app, writer, reader, server.qpack().clone(), summary)
                .await
                .unwrap();
        });

        let (writer, reader) = client.open_bi().await.unwrap();
        let req = http::Request::get(bad_uri)
            .body(Empty::<Bytes>::new())
            .unwrap();
        let qpack = client.qpack().clone();
        let (_, response) = tokio::join!(
            writer.write_request(req, qpack.clone()),
            reader.read_response(http::Method::GET, qpack),
        );
        let response = response.unwrap();
        assert_eq!(response.status(), http::StatusCode::MISDIRECTED_REQUEST);
        serving.await.unwrap();
    }
}

#[tokio::test]
async fn handle_request_cancels_write_stream_when_service_fails() {
    let (client, server) = transport::connection_pair();
    let app = service(|_: http::Request<Body>| async move {
        Err::<http::Response<Empty<Bytes>>, BoxError>(Box::new(std::io::Error::other("boom")))
    });
    let summary = handshake(Some("alice.dhttp.net"));
    let serving = tokio::spawn(async move {
        let (writer, reader) = server.accept_bi().await.unwrap();
        assert!(
            handle_request(app, writer, reader, server.qpack().clone(), summary)
                .await
                .is_err()
        );
    });

    let (writer, reader) = client.open_bi().await.unwrap();
    let req = http::Request::get("https://alice.dhttp.net/fail")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let qpack = client.qpack().clone();
    let (_send_res, recv_res) = tokio::join!(
        writer.write_request(req, qpack.clone()),
        reader.read_response(http::Method::GET, qpack),
    );
    assert!(recv_res.is_err());
    serving.await.unwrap();
}

#[tokio::test]
async fn handle_request_keeps_non_dhttp_local_name_intact() {
    let (client, server) = transport::connection_pair();
    let app = service(|req: http::Request<Body>| async move {
        assert_eq!(req.uri().to_string(), "https://localhost:4433/lookup");
        Ok(http::Response::new(Full::new(Bytes::from_static(b"ok"))))
    });
    let summary = handshake(Some("localhost"));
    let serving = tokio::spawn(async move {
        let (writer, reader) = server.accept_bi().await.unwrap();
        handle_request(app, writer, reader, server.qpack().clone(), summary)
            .await
            .unwrap();
    });

    let (writer, reader) = client.open_bi().await.unwrap();
    let req = http::Request::get("https://localhost:4433/lookup")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let qpack = client.qpack().clone();
    let (_, response) = tokio::join!(
        writer.write_request(req, qpack.clone()),
        reader.read_response(http::Method::GET, qpack),
    );
    let response = response.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    serving.await.unwrap();
}

#[test]
fn request_modes_select_unary_or_duplex_into_future() {
    fn assert_unary<F: IntoFuture<Output = Result<http::Response<Body>>>>(_: F) {}
    fn assert_duplex<
        F: IntoFuture<Output = Result<(BoxFuture<()>, BoxFuture<http::Response<Body>>)>>,
    >(
        _: F,
    ) {
    }

    let ep = Endpoint::anonymous();
    let uri: http::Uri = "https://server~/echo".parse().unwrap();
    assert_unary(ep.get(uri.clone()));
    assert_unary(ep.post(uri.clone()).bytes("hello").header(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain"),
    ));
    let stream = StreamBody::new(futures::stream::iter([Ok::<_, std::convert::Infallible>(
        Frame::data(Bytes::from_static(b"chunk")),
    )]));
    assert_duplex(ep.post(uri).body(stream).header(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/octet-stream"),
    ));
}

#[tokio::test]
async fn pool_shutdown_closes_each_cached_connection_and_empties_the_pool() {
    let pool = h3x::Pool::new(|_: u8, _| async { Ok(transport::connection_pair().0) });
    let first = pool.get(&1).await.unwrap();
    let second = pool.get(&2).await.unwrap();

    close_connections(&pool);
    assert!(pool.drain().is_empty());
    assert_eq!(
        first.transport().close_code(),
        h3x::ErrorCode::NoError.as_u64()
    );
    assert_eq!(
        second.transport().close_code(),
        h3x::ErrorCode::NoError.as_u64()
    );
    close_connections(&pool);
}

#[tokio::test]
async fn identity_change_evicts_only_the_connection_that_failed_verification() {
    let pool = h3x::Pool::new(|_: u8, _| async { Ok(transport::connection_pair().0) });
    let old = pool.get(&1).await.unwrap();
    let alternate = transport::connection_pair().0;
    assert!(pool.insert(1, alternate.clone()).is_ok());

    let owner = OwnerHash::try_from("a".repeat(64).as_str()).unwrap();
    let result = check_pooled_identity(&pool, &1, &old, uri::verify_owner_hash(None, &owner));
    assert!(matches!(result, Err(Error::RemoteIdentityChanged)));
    let next = pool.get(&1).await.unwrap();
    assert!(std::ptr::eq(next.transport(), alternate.transport()));
    assert_eq!(
        old.transport().close_code(),
        h3x::ErrorCode::NoError.as_u64()
    );
    assert_eq!(next.transport().close_code(), 0);
}

#[tokio::test(start_paused = true)]
async fn stalled_connection_returns_timed_out() {
    let start = tokio::time::Instant::now();
    let result = connection_timeout(std::future::pending::<Result<()>>()).await;
    assert!(matches!(result, Err(Error::Io(error)) if error.kind() == io::ErrorKind::TimedOut));
    assert_eq!(start.elapsed(), CONNECTION_TIMEOUT);
}

#[test]
fn replaces_valid_staple_before_network_initialization() {
    use qtls::{CertificateDer, PemObject, PrivateKeyDer};

    let root = tempfile::tempdir().unwrap();
    let profile = root.path().join("alice/ssl");
    crate::test_credentials::generate(root.path(), &[("alice", "alice.dhttp.net")]);
    let read = |name| std::fs::read(profile.join(name)).unwrap();
    let leaf = CertificateDer::from_pem_slice(&read("fullchain.crt")).unwrap();
    let ca = CertificateDer::from_pem_slice(&std::fs::read(root.path().join("ca.crt")).unwrap())
        .unwrap();
    let create = |staple| {
        let key = PrivateKeyDer::from_pem_slice(&read("privkey.pem")).unwrap();
        qbase::endpoint::Endpoint::new(
            "alice.dhttp.net",
            vec![leaf.clone(), ca.clone()],
            key,
            staple,
        )
        .unwrap()
    };

    assert!(matches!(network(), Err(Error::NetworkNotInitialized)));
    qtls::RootCerts::set([DHTTP_ROOT_CA_DER.into()]).unwrap();
    let endpoint = Endpoint::from(create(b"old staple".to_vec()));
    let alias = endpoint.clone();
    let staple = read("stapling.ocsp");
    let replacement = endpoint.replace_identity(create(staple.clone())).unwrap();
    assert_eq!(replacement.identity().unwrap().ocsp(), staple);
    assert_eq!(alias.identity().unwrap().ocsp(), staple);
}
