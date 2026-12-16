#[path = "support/network.rs"]
mod network;

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use dhttp::{AddressBook, Endpoint, Error, Scope, Scopes, resolve::*};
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
    assert!(matches!(
        dhttp::watch_bindings(),
        Err(Error::NetworkNotInitialized)
    ));
    assert!(matches!(
        dhttp::watch_addresses(Scopes::ALL),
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

    let mut bindings = dhttp::watch_bindings().unwrap();
    assert_eq!(
        bindings.borrow().as_ref(),
        dhttp::active_bindings().unwrap()
    );
    let mut addresses = dhttp::watch_addresses(Scope::Loopback.into()).unwrap();
    let same_scope = dhttp::watch_addresses(Scope::Loopback.into()).unwrap();
    let all_scopes = dhttp::watch_addresses(Scopes::ALL).unwrap();
    assert!(addresses.same_channel(&same_scope));
    assert!(!addresses.same_channel(&all_scopes));

    let endpoints = network::loopback_endpoints();
    assert!(!endpoints.is_empty());
    tokio::time::timeout(Duration::from_secs(3), addresses.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(addresses.borrow_and_update().as_ref(), endpoints);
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
    let mut followers = Box::pin(futures::future::join_all(
        std::iter::repeat_with(request).take(19),
    ));
    assert!(futures::poll!(&mut followers).is_pending());
    resolver.release.notify_one();
    let (leader, followers) = tokio::time::timeout(limit, async { tokio::join!(first, followers) })
        .await
        .unwrap();
    let Some(Error::Quic(leader_error)) = leader.unwrap().err() else {
        panic!("a missing DNS result must preserve the QUIC error category");
    };
    for follower in followers {
        let Some(Error::Quic(error)) = follower.err() else {
            panic!("a shared dial failure must preserve the QUIC error category");
        };
        assert!(Arc::ptr_eq(&leader_error, &error));
    }
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 2);

    for socket in old {
        assert!(
            dock.find_socket(socket.address())
                .is_some_and(|live| Arc::ptr_eq(&socket, &live))
        );
    }
    assert!(dock.find_socket(temporary_bound).is_some());

    // Retiring an active binding triggers immediate event-driven rebind via Dock::on_socket_closed.
    let active = bindings.borrow_and_update().clone();
    let binding = active
        .iter()
        .find(|b| b.address.ip().is_loopback())
        .unwrap();
    let retired = dock.find_socket(binding.address).unwrap();
    dock.recycle(
        retired.address(),
        std::io::Error::other("test retires active binding"),
    );
    tokio::time::timeout(limit, async {
        loop {
            bindings.changed().await.unwrap();
            if bindings.borrow_and_update().iter().any(|current| {
                current.device == binding.device
                    && current.address.ip() == binding.address.ip()
                    && dock.find_socket(current.address).is_some_and(|socket| {
                        socket.ifindex() == retired.ifindex() && !Arc::ptr_eq(&socket, &retired)
                    })
            }) {
                break;
            }
        }
    })
    .await
    .expect("on_socket_closed should trigger immediate rebind");

    let managed = dhttp::active_bindings().unwrap();
    dhttp::shutdown().await.unwrap();
    dhttp::shutdown().await.unwrap();
    assert!(bindings.has_changed().unwrap());
    assert!(bindings.borrow_and_update().is_empty());
    assert!(addresses.has_changed().is_err());
    assert!(all_scopes.has_changed().is_err());
    assert!(matches!(
        dhttp::watch_bindings(),
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotConnected
    ));
    assert!(matches!(
        dhttp::watch_addresses(Scopes::ALL),
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotConnected
    ));
    assert!(matches!(
        dhttp::active_bindings(),
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotConnected
    ));
    assert!(matches!(
        dhttp::init().await,
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotConnected
    ));
    assert!(
        managed
            .iter()
            .all(|binding| dock.find_socket(binding.address).is_none())
    );
    assert!(dock.find_socket(temporary_bound).is_some());
}
