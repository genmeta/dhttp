#[path = "support/network.rs"]
mod network;

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use dhttp::{AddressBook, Endpoint, Error, resolve::*};
use futures::{FutureExt, StreamExt};

#[derive(Debug)]
struct TestResolver {
    calls: AtomicUsize,
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
}
impl std::fmt::Display for TestResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("test resolver")
    }
}
impl dhttp::resolve::Publish for TestResolver {
    fn publish<'a>(
        &'a self,
        _: &mut dyn Iterator<Item = dhttp::resolve::EndpointAddr>,
    ) -> dhttp::resolve::PublishFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}
impl Resolve for TestResolver {
    fn lookup<'a>(&'a self, name: &'a str, _: &'a str, _: Option<Family>) -> ResolveFuture<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        async move {
            if name == "sleep.dhttp.net" {
                self.started.notify_one();
                self.release.notified().await;
                return Ok(futures::stream::empty().boxed());
            }
            Ok(futures::stream::iter([(
                Source::System,
                EndpointAddr::direct("127.0.0.1:4433".parse().unwrap()),
            )])
            .boxed())
        }
        .boxed()
    }
}

#[tokio::test]
async fn network_initializes_once_and_rebinds_on_socket_close() {
    assert!(matches!(
        dhttp::active_bindings(),
        Err(Error::NetworkNotInitialized)
    ));
    let resolver = Arc::new(TestResolver {
        calls: AtomicUsize::new(0),
        started: Default::default(),
        release: Default::default(),
    });
    NameService::add(resolver.clone());
    let dock = qprotocol::Dock::global();
    let temporary = dock
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let temporary_bound = temporary.socket().address();

    let (first, second) = tokio::join!(dhttp::init(), dhttp::init());
    first.unwrap();
    second.unwrap();

    let endpoints = network::loopback_endpoints();
    assert!(!endpoints.is_empty());
    for endpoint in &endpoints {
        let socket = dock.topology().quic().find_socket(*endpoint).unwrap();
        assert_ne!(socket.ifindex(), 0);
        assert_eq!(
            AddressBook::global().mdns_query(endpoint.addr().ip()),
            Some(endpoint.addr())
        );
    }
    assert_ne!(
        AddressBook::global().mdns_query(temporary_bound.ip()),
        Some(temporary_bound)
    );
    let records = NameService::get()
        .lookup("injected.test", "", None)
        .await
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    assert_eq!(records.len(), 1);
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);

    let (a, b) = tokio::join!(dhttp::refresh(), dhttp::refresh());
    a.unwrap();
    b.unwrap();
    assert_eq!(endpoints, network::loopback_endpoints());
    let old: Vec<_> = endpoints
        .iter()
        .map(|ep| dock.find_socket(ep.addr()).unwrap())
        .collect();

    // Refresh must preserve in-flight lookups and healthy sockets.
    let request = || {
        std::future::IntoFuture::into_future(
            Endpoint::anonymous().get("https://sleep~/".parse().unwrap()),
        )
    };
    let first = tokio::spawn(request());
    let limit = Duration::from_secs(3);
    tokio::time::timeout(limit, resolver.started.notified())
        .await
        .unwrap();
    let mut waiter = Box::pin(request());
    assert!(futures::poll!(&mut waiter).is_pending());
    dhttp::refresh().await.unwrap();
    assert!(!first.is_finished());
    assert!(futures::poll!(&mut waiter).is_pending());
    drop(waiter);
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 2);
    resolver.release.notify_one();
    assert!(
        tokio::time::timeout(limit, first)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );

    for socket in old {
        assert!(
            dock.find_socket(socket.address())
                .is_some_and(|live| Arc::ptr_eq(&socket, &live))
        );
    }
    assert!(dock.find_socket(temporary_bound).is_some());

    // Retiring an active binding triggers immediate event-driven rebind via Dock::on_socket_closed.
    let active = dhttp::active_bindings().unwrap();
    let binding = active
        .iter()
        .find(|b| b.address.ip().is_loopback())
        .unwrap();
    let retired = dock.find_socket(binding.address).unwrap();
    dock.recycle(
        retired.address(),
        std::io::Error::other("test retires active binding"),
    );
    assert!(!dhttp::active_bindings().unwrap().contains(binding));
    tokio::time::timeout(limit, async {
        loop {
            let active = dhttp::active_bindings().unwrap();
            if active.iter().any(|current| {
                current.device == binding.device
                    && current.address.ip() == binding.address.ip()
                    && dock.find_socket(current.address).is_some_and(|socket| {
                        socket.ifindex() == retired.ifindex() && !Arc::ptr_eq(&socket, &retired)
                    })
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("on_socket_closed should trigger immediate rebind");
}
