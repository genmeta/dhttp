// Use the production filter without publishing a network configuration API.
#[path = "../src/lib.rs"]
pub mod implementation;
pub use implementation::*;

use dquic::{Dock, RootCerts};
use netwatcher::{Interface, InterfaceDiff, IpRecord, UpdateDiff};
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
    network::addresses(&nic)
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
    let binding = || {
        addresses.borrow().iter().find_map(|ep| match ep {
            dquic::dbasis::EndpointAddr::Direct { addr } if addr.ip() == ip => {
                dock.find_socket(*addr)
            }
            _ => None,
        })
    };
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
    let mut interfaces = HashMap::from([(index, nic), (other.index, other.clone())]);
    let mut diff = UpdateDiff::default();
    diff.added.insert(other.index, other);
    network.apply(&interfaces, Some(&diff));
    assert!(Arc::ptr_eq(&old, &binding().unwrap()));
    assert_eq!(probe(), index);

    interfaces.get_mut(&index).unwrap().name = "docker0".into();
    let mut diff = UpdateDiff::default();
    diff.modified.insert(
        index,
        InterfaceDiff {
            name_changed: true,
            ..Default::default()
        },
    );
    network.apply(&interfaces, Some(&diff));
    let new = binding().unwrap();
    assert!(dock.find_socket(old.address()).is_none());
    assert_eq!(new.ifindex(), index + 1);
    assert_eq!(probe(), index + 1);

    let mut diff = UpdateDiff::default();
    let other = interfaces.get_mut(&(index + 1)).unwrap();
    diff.modified.entry(other.index).or_default().addrs_removed = std::mem::take(&mut other.ips);
    network.apply(&interfaces, Some(&diff));
    assert!(binding().is_none());
    assert_eq!(probe(), index);
    network.apply(&HashMap::new(), None);
    assert_eq!(probe(), 0);

    dock.with_socket_factory(Arc::new(|_| Err(io::ErrorKind::AddrNotAvailable.into())));
    network.apply(&loopback, None);
    assert!(binding().is_none());
    dock.with_socket_factory(Arc::new(move |addr| dquic::UdpSocket::bind(addr, index)));
    // No watch_dog is running and there is no new interface snapshot.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let recovered = binding().unwrap();
    network.apply(&loopback, Some(&UpdateDiff::default()));
    assert!(Arc::ptr_eq(&recovered, &binding().unwrap()));
    dock.with_socket_factory(Arc::new(|_| Err(io::ErrorKind::AddrNotAvailable.into())));
    dock.recycle(recovered.address(), io::ErrorKind::ConnectionReset.into());
    network.apply(&HashMap::new(), None);
    // Re-adding the same IP starts a fresh delay. The old retry must not act on it.
    tokio::time::sleep(Duration::from_millis(500)).await;
    network.apply(&loopback, None);
    dock.with_socket_factory(Arc::new(move |addr| dquic::UdpSocket::bind(addr, index)));
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(binding().is_none());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(binding().is_some());
    network.apply(&HashMap::new(), None);
}
