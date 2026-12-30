use dhttp::ArcAddrBook;
use dquic::{Dock, RootCerts, UdpSocket, dbasis::EndpointAddr};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

#[tokio::test(start_paused = true)]
async fn recycling_rebinds_synchronously_and_shutdown_preserves_unowned_sockets() {
    let dock = Dock::global();
    let temporary = dock
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    dhttp::shutdown().await.unwrap();
    assert!(RootCerts::certificates().is_err());
    let (a, b) = tokio::join!(dhttp::init(), dhttp::init());
    a.unwrap();
    b.unwrap();
    let addresses = ArcAddrBook::global().watch_endpoints();
    let sockets = || {
        addresses
            .borrow()
            .iter()
            .filter_map(|ep| match ep {
                EndpointAddr::Direct { addr } if addr.ip().is_loopback() => dock.find_socket(*addr),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let initial = sockets();
    let old = initial.iter().find(|s| s.address().is_ipv4()).unwrap();
    let probe = dock
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    assert_ne!(old.ifindex(), 0);
    assert_eq!(probe.socket().ifindex(), old.ifindex());
    dock.recycle(old.address(), io::ErrorKind::ConnectionReset.into());
    let after = sockets();
    assert_eq!(initial.len(), after.len());
    assert!(after.iter().any(|s| s.ifindex() == old.ifindex()
        && s.address().ip() == old.address().ip()
        && !Arc::ptr_eq(s, old)));
    for s in initial.iter().filter(|s| !Arc::ptr_eq(s, old)) {
        assert!(Arc::ptr_eq(s, &dock.find_socket(s.address()).unwrap()));
    }

    // Fail the immediate rebind and the first retry without changing the interface list.
    let ip = old.address().ip();
    let index = old.ifindex();
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = attempts.clone();
    dock.with_socket_factory(Arc::new(move |addr| {
        if addr.ip() == ip && count.fetch_add(1, Ordering::Relaxed) != 2 {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        UdpSocket::bind(addr, index)
    }));
    let current = after.iter().find(|s| s.address().ip() == ip).unwrap();
    dock.recycle(current.address(), io::ErrorKind::ConnectionReset.into());
    assert_eq!(attempts.load(Ordering::Relaxed), 1);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let recovered = sockets()
        .into_iter()
        .find(|s| s.address().ip() == ip)
        .unwrap();
    assert_eq!(attempts.load(Ordering::Relaxed), 3);
    for s in after.iter().filter(|s| s.address().ip() != ip) {
        assert!(Arc::ptr_eq(s, &dock.find_socket(s.address()).unwrap()));
    }

    dock.recycle(recovered.address(), io::ErrorKind::ConnectionReset.into());
    assert_eq!(attempts.load(Ordering::Relaxed), 4);
    dhttp::shutdown().await.unwrap();
    dhttp::shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(attempts.load(Ordering::Relaxed), 4);
    assert!(sockets().is_empty());
    assert!(dock.find_socket(temporary.socket().address()).is_some());
    dhttp::init().await.unwrap();
    assert!(sockets().is_empty());
}
