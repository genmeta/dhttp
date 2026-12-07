#[path = "../support/endpoint.rs"]
mod support_endpoint;
#[path = "../support/transport.rs"]
mod transport;

use super::*;
use bytes::Bytes;
use http_body::Frame;
use http_body_util::{BodyExt, Empty, Full, StreamBody};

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
    let entries = HashMap::from([
        (key(alice(), "bob.dhttp.net"), "named"),
        (key(Endpoint::anonymous(), "bob.dhttp.net"), "anonymous"),
        (key(alice(), "ddns.genmeta.net:4433"), "p4433"),
        (key(alice(), "ddns.genmeta.net:8443"), "p8443"),
    ]);
    assert_eq!(entries.get(&key(alice(), "bob.dhttp.net")), Some(&"named"));
    assert_eq!(
        entries.get(&key(Endpoint::from(Anonymous), "bob.dhttp.net")),
        Some(&"anonymous")
    );
    assert_eq!(
        entries.get(&key(alice(), "ddns.genmeta.net:4433")),
        Some(&"p4433")
    );
    assert_eq!(
        entries.get(&key(alice(), "ddns.genmeta.net:8443")),
        Some(&"p8443")
    );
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
