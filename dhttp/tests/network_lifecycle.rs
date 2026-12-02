#[path = "support/network.rs"]
mod network;

use dhttp::{AddressBook, DhttpNetwork, Error, resolve::*};
use futures::{FutureExt, StreamExt};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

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
async fn network_initializes_once() {
    assert!(matches!(
        DhttpNetwork::global(),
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
    let temporary_bound = temporary.socket().local_addr().unwrap();
    let (first, second) = tokio::join!(DhttpNetwork::init(), DhttpNetwork::init());
    let network = first.unwrap();
    assert!(std::ptr::eq(network, second.unwrap()));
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
    assert_eq!(
        resolver.calls.load(Ordering::SeqCst),
        1,
        "startup must preserve the globally registered resolver"
    );
    let peer = EndpointAddr::direct("127.0.0.1:4433".parse().unwrap());
    assert!(!AddressBook::global().matches(peer).is_empty());
    let (a, b) = tokio::join!(network.resume(), network.resume());
    a.unwrap();
    b.unwrap();
    assert_eq!(endpoints, network::loopback_endpoints());
    let old: Vec<_> = endpoints
        .iter()
        .map(|ep| dock.find_socket(ep.addr()).unwrap())
        .collect();
    // Both callers have already borrowed the old pool. keep DNS pending across a foreground refresh.
    let request = || {
        std::future::IntoFuture::into_future(
            dhttp::Anonymous.get("https://sleep~/".parse().unwrap()),
        )
    };
    let first = tokio::spawn(request());
    let limit = std::time::Duration::from_secs(3);
    tokio::time::timeout(limit, resolver.started.notified())
        .await
        .unwrap();
    let mut waiter = request();
    assert!(futures::poll!(&mut waiter).is_pending());
    network.restart_after_wake().await.unwrap();
    assert!(!first.is_finished());
    assert!(futures::poll!(&mut waiter).is_pending());
    drop(waiter);
    assert_eq!(
        resolver.calls.load(Ordering::SeqCst),
        2,
        "refresh must preserve the in-flight lookup"
    );
    resolver.release.notify_one();
    assert!(
        tokio::time::timeout(limit, first)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    let after = network::loopback_endpoints();
    assert!(!after.is_empty());
    for socket in old {
        assert!(
            dock.find_socket(socket.local_addr().unwrap())
                .is_some_and(|live| Arc::ptr_eq(&socket, &live))
        );
    }
    assert!(
        dock.find_socket(temporary_bound).is_some(),
        "a foreign binding belongs to its own caller"
    );
    assert!(std::ptr::eq(network, DhttpNetwork::global().unwrap()));
}
