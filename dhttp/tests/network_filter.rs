// Use the production filter without publishing a network configuration API.
#[path = "../src/lib.rs"]
pub mod implementation;
pub use implementation::*;

use dquic::{Dock, RootCerts};
use netwatcher::{Interface, InterfaceDiff, IpRecord, Update, UpdateDiff};
use std::{collections::HashMap, io, net::IpAddr, sync::Arc, time::Duration};

fn selected(name: &str, records: &[&str]) -> Vec<IpAddr> {
    let nic = Interface {
        index: 7,
        name: name.to_owned(),
        hw_addr: String::new(),
        ips: records
            .iter()
            .map(|ip| IpRecord {
                ip: ip.parse().unwrap(),
                prefix_len: 64,
            })
            .collect(),
    };
    network::filter_eligible(&nic).collect()
}

#[test]
fn exclude_host_only_and_container_interfaces_before_binding_either_family() {
    for name in [
        "docker0",
        "docker_gwbridge",
        "br-123456abcdef",
        "veth98a1b2",
        "podman0",
        "cni0",
        "Thunderbolt Bridge",
    ] {
        assert!(
            selected(name, &["192.168.42.2", "fd00::2"]).is_empty(),
            "{name}"
        );
    }
    #[cfg(target_vendor = "apple")]
    for name in ["bridge0", "bridge100", "awdl0", "llw0", "vmenet0"] {
        assert!(
            selected(name, &["192.168.42.2", "fd00::2"]).is_empty(),
            "{name}"
        );
    }
    assert!(selected("tun0", &["198.19.0.1", "fd00::1"]).is_empty());
}

#[test]
fn keep_dual_stack_unicast_and_loopback_only() {
    let expected =
        ["192.168.1.2", "fd00::2", "127.0.0.1", "::1"].map(|ip| ip.parse::<IpAddr>().unwrap());
    let name = if cfg!(target_vendor = "apple") {
        "en0"
    } else {
        "eth0"
    };
    assert_eq!(
        selected(
            name,
            &[
                "192.168.1.2",
                "fd00::2",
                "127.0.0.1",
                "::1",
                "0.0.0.0",
                "::",
                "224.0.0.251",
                "ff02::fb",
                "169.254.0.1",
                "fe80::1",
                "255.255.255.255",
                "::ffff:10.0.0.1"
            ]
        ),
        expected
    );
}

#[cfg(target_os = "macos")]
#[test]
fn prefer_stable_ipv6_and_keep_one_temporary_address_per_uncovered_prefix() {
    let records = [
        "fd00::1", "fd00::2", "fd01::1", "fd01::2", "fd02::1", "fd02::2",
    ]
    .map(|ip| IpRecord {
        ip: ip.parse().unwrap(),
        prefix_len: 64,
    });
    let queries = std::cell::Cell::new(0);
    let mut ips = network::prefer_stable_ipv6(records.iter(), |addr| {
        queries.set(queries.get() + 1);
        match addr.segments() {
            [0xfd00, .., 2] => 0,    // A stable address following a temporary one.
            [0xfd02, .., 2] => 0x10, // A deprecated address cannot displace a temporary one.
            _ => 0x80,
        }
    });
    assert_eq!(ips.next(), Some(records[1].ip));
    assert_eq!(queries.get(), 2);
    assert_eq!(ips.collect::<Vec<_>>(), [records[2].ip, records[4].ip]);
}

#[tokio::test(start_paused = true)]
async fn interface_changes_update_the_factory_and_only_rebind_affected_addresses() {
    RootCerts::set([CertificateDer::from(DHTTP_ROOT_CA_DER)]).unwrap();
    NameServices::global().unwrap();
    let network = Arc::new(network::Network::default());
    let _watcher = network.launch_netio().await.unwrap();
    let dock = Dock::global();
    let ip = "127.0.0.1".parse::<IpAddr>().unwrap();
    let probe = || {
        dock.ephemeral_socket((ip, 0).into())
            .unwrap()
            .socket()
            .ifindex()
    };
    let addresses = ArcAddrBook::global().watch_endpoints();
    let sockets = || {
        addresses
            .borrow()
            .iter()
            .filter_map(|ep| match ep {
                dquic::dbasis::EndpointAddr::Direct { addr } if addr.ip() == ip => {
                    dock.find_socket(*addr)
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let binding = || sockets().into_iter().next();
    let old = binding().unwrap();
    let index = old.ifindex();
    let mut nic = netwatcher::list_interfaces()
        .unwrap()
        .remove(&index)
        .unwrap();
    nic.ips.retain(|record| record.ip == ip);
    let loopback = HashMap::from([(index, nic.clone())]);
    let mut other = nic.clone();
    other.index += 1;
    let link_local = IpRecord {
        ip: "169.254.1.2".parse().unwrap(),
        prefix_len: 16,
    };
    other.ips.push(link_local.clone());
    let mut third = other.clone();
    third.index += 1;
    third.ips = vec![link_local];
    let mut update = Update {
        is_initial: false,
        interfaces: HashMap::from([(index, nic), (other.index, other.clone())]),
        diff: UpdateDiff::default(),
    };
    update.diff.added.insert(other.index, other);
    network.apply(&update);
    assert_eq!(sockets().len(), 1);

    // Only the last two interfaces share this update. The first still owns 127.0.0.1.
    update.diff = UpdateDiff::default();
    update.interfaces.insert(third.index, third.clone());
    update.diff.added.insert(third.index, third);
    network.apply(&update);
    assert_eq!(sockets().len(), 1);
    assert!(Arc::ptr_eq(&old, &binding().unwrap()));
    assert_eq!(probe(), index);

    update.interfaces.get_mut(&index).unwrap().name = "docker0".into();
    update.diff = UpdateDiff::default();
    update.diff.modified.insert(
        index,
        InterfaceDiff {
            name_changed: true,
            ..Default::default()
        },
    );
    network.apply(&update);
    assert_eq!(sockets().len(), 2);
    let new = sockets()
        .into_iter()
        .find(|s| s.ifindex() == index + 1)
        .unwrap();
    assert_ne!(old.address(), new.address());
    assert_eq!(probe(), index + 1);
    let old_addr = old.address();
    let old_socket = Arc::downgrade(&old);
    drop(old);
    assert!(old_socket.upgrade().is_none());
    dock.recycle(old_addr, io::ErrorKind::NetworkDown.into());
    assert_eq!(sockets().len(), 1);
    assert!(Arc::ptr_eq(&new, &binding().unwrap()));

    update.diff = UpdateDiff::default();
    let other = update.interfaces.get_mut(&(index + 1)).unwrap();
    update
        .diff
        .modified
        .entry(other.index)
        .or_default()
        .addrs_removed = std::mem::take(&mut other.ips);
    network.apply(&update);
    assert!(Arc::ptr_eq(&new, &binding().unwrap()));
    assert_eq!(probe(), index);
    dock.recycle(new.address(), io::ErrorKind::NetworkDown.into());
    assert!(binding().is_none());
    let removed = Update {
        is_initial: false,
        interfaces: HashMap::new(),
        diff: UpdateDiff {
            removed: loopback.clone(),
            ..Default::default()
        },
    };
    let added = Update {
        is_initial: false,
        interfaces: loopback.clone(),
        diff: UpdateDiff {
            added: loopback,
            ..Default::default()
        },
    };
    network.apply(&removed);
    assert_eq!(probe(), 0);

    dock.with_socket_factory(Arc::new(|_| Err(io::ErrorKind::AddrNotAvailable.into())));
    network.apply(&added);
    assert!(binding().is_none());
    dock.with_socket_factory(Arc::new(move |addr| dquic::UdpSocket::bind(addr, index)));
    // No watch_dog is running and there is no new interface snapshot.
    tokio::time::sleep(Duration::from_millis(3100)).await;
    let recovered = binding().unwrap();
    network.apply(&added);
    assert_eq!(sockets().len(), 1);
    assert!(Arc::ptr_eq(&recovered, &binding().unwrap()));
    dock.with_socket_factory(Arc::new(|_| Err(io::ErrorKind::AddrNotAvailable.into())));
    dock.recycle(recovered.address(), io::ErrorKind::ConnectionReset.into());
    network.apply(&removed);
    // Re-adding the same IP starts a fresh delay. The old retry must not act on it.
    tokio::time::sleep(Duration::from_millis(500)).await;
    network.apply(&added);
    dock.with_socket_factory(Arc::new(move |addr| dquic::UdpSocket::bind(addr, index)));
    tokio::time::sleep(Duration::from_millis(2600)).await;
    assert!(binding().is_none());
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Keep the old port occupied until its replacement has been registered.
    let previous = binding().unwrap();
    let previous_addr = previous.address();
    network.apply(&removed);
    network.apply(&added);
    drop(previous);
    assert!(dock.find_socket(previous_addr).is_none());
    let replacement = binding().unwrap();
    dock.recycle(previous_addr, io::ErrorKind::NetworkDown.into());
    assert!(Arc::ptr_eq(&replacement, &binding().unwrap()));
    assert_eq!(sockets().len(), 1);

    // Another IPv4 address on the same interface should not open a second socket.
    let extra_ip = "127.0.0.2".parse().unwrap();
    let extra = IpRecord {
        ip: extra_ip,
        prefix_len: 8,
    };
    let mut update = added;
    update.diff = UpdateDiff::default();
    let nic = update.interfaces.get_mut(&index).unwrap();
    nic.ips.push(extra.clone());
    let diff = update.diff.modified.entry(index).or_default();
    diff.addrs_added.push(extra);
    let (tx, mut attempts) = tokio::sync::mpsc::unbounded_channel();
    dock.with_socket_factory(Arc::new(move |addr| {
        tx.send(addr.ip()).unwrap();
        Err(io::ErrorKind::AddrNotAvailable.into())
    }));
    network.apply(&update);
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(attempts.try_recv().is_err());
    assert_eq!(sockets().len(), 1);

    // Losing the original IP while recovery sleeps selects its replacement immediately.
    dock.recycle(
        binding().unwrap().address(),
        io::ErrorKind::NetworkDown.into(),
    );
    let removed_ip = update.interfaces.get_mut(&index).unwrap().ips.remove(0);
    let diff = update.diff.modified.get_mut(&index).unwrap();
    diff.addrs_added.clear();
    diff.addrs_removed.push(removed_ip);
    network.apply(&update);
    assert_eq!(attempts.try_recv().unwrap(), extra_ip);
    tokio::time::sleep(Duration::from_millis(3100)).await;
    assert_eq!(attempts.try_recv().unwrap(), extra_ip);
    assert!(attempts.try_recv().is_err());
}
