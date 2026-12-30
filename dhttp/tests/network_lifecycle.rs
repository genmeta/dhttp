use dhttp::{ArcAddrBook, Error};
use dquic::{Dock, dbasis::EndpointAddr};
use std::{io, sync::Arc};

#[tokio::test]
async fn recycling_rebinds_synchronously_and_shutdown_preserves_unowned_sockets() {
    let dock = Dock::global();
    let temporary = dock
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    dhttp::shutdown().await.unwrap();
    assert!(matches!(
        dhttp::refresh().await,
        Err(Error::NetworkNotInitialized)
    ));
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
    dhttp::refresh().await.unwrap();
    assert!(
        initial
            .iter()
            .all(|s| Arc::ptr_eq(s, &dock.find_socket(s.address()).unwrap()))
    );
    dock.recycle(old.address(), io::ErrorKind::ConnectionReset.into());
    let after = sockets();
    assert_eq!(initial.len(), after.len());
    assert!(after.iter().any(|s| s.ifindex() == old.ifindex()
        && s.address().ip() == old.address().ip()
        && !Arc::ptr_eq(s, old)));
    for s in initial.iter().filter(|s| !Arc::ptr_eq(s, old)) {
        assert!(Arc::ptr_eq(s, &dock.find_socket(s.address()).unwrap()));
    }
    dhttp::shutdown().await.unwrap();
    dhttp::shutdown().await.unwrap();
    assert!(sockets().is_empty());
    assert!(dock.find_socket(temporary.socket().address()).is_some());
    assert!(matches!(dhttp::refresh().await, Err(Error::Stopped)));
    dhttp::init().await.unwrap();
    assert!(sockets().is_empty());
}
