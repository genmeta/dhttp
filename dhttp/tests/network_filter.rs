// Use the production filter without publishing a network configuration API.
#[path = "../src/lib.rs"]
pub mod implementation;
pub use implementation::*;

use dquic::{Dock, RootCerts};
use netwatcher::{Interface, InterfaceDiff, IpRecord, Update, UpdateDiff};
use network::ipv6;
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
fn active_interfaces_override_exclusions_by_name() {
    const ACTIVE: &str = " docker0, Thunderbolt Bridge \r\ntun0\n, ";
    // Isolate the environment from other tests that enumerate interfaces.
    if std::env::var("DHTTP_ACTIVE_INTERFACES").as_deref() != Ok(ACTIVE) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "active_interfaces_override_exclusions_by_name"])
            .env("DHTTP_ACTIVE_INTERFACES", ACTIVE)
            .env("DHTTP_NIC_NAMES", "eth0,docker01")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        return;
    }

    let ips = ["192.168.42.2", "fd00::2"];
    let expected = ips.map(|ip| ip.parse::<IpAddr>().unwrap());
    for name in ["docker0", "Thunderbolt Bridge", "eth0"] {
        assert_eq!(selected(name, &ips), expected, "{name}");
    }
    assert_eq!(
        selected("tun0", &["198.19.0.1", "fd00::2", "0.0.0.0", "ff02::fb"]),
        ["198.19.0.1", "fd00::2"].map(|ip| ip.parse::<IpAddr>().unwrap())
    );
    assert!(selected("docker01", &ips).is_empty());
    assert!(selected("eth1", &ips).is_empty());
}

#[test]
fn keep_dual_stack_unicast_and_loopback_only() {
    let expected = ["192.168.1.2", "fd00::2", "127.0.0.1", "::1", "fe80::1"]
        .map(|ip| ip.parse::<IpAddr>().unwrap());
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

#[test]
fn ipv6_binding_candidates_follow_dquic_public_routing() {
    let expected = ["2606:4700::1", "64:ff9b::1"].map(|ip| ip.parse::<IpAddr>().unwrap());
    assert_eq!(
        selected(
            "eth0",
            &[
                "2606:4700::1",
                "64:ff9b::1",
                "2001:db8::1",
                "2002::1",
                "3fff::1",
                "2001:2::1",
            ],
        ),
        expected
    );
}

#[test]
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
fn read_ipv6_flags_from_the_os() {
    let ip = std::net::Ipv6Addr::LOCALHOST;
    let interfaces = netwatcher::list_interfaces().unwrap();
    // Linux can have IPv6 disabled, including on loopback.
    if let Some(nic) = interfaces
        .values()
        .find(|nic| nic.ipv6_ips().any(|a| *a == ip))
    {
        assert_eq!(
            ipv6::lookup()(nic, ip),
            ipv6::Status::Preferred { temporary: false }
        );
        if let Some(lla) = nic.ipv6_ips().find(|addr| addr.is_unicast_link_local()) {
            assert_ne!(ipv6::lookup()(nic, *lla), ipv6::Status::Unknown);
        }
    }
}

#[test]
fn ipv6_prefers_lifetime_then_stability_within_each_scope() {
    use ipv6::Status::*;

    // Lowest IP and incumbent both lose to a better rank.
    let groups = ["2606:4700", "fd00", "fe80"].map(|prefix| {
        [
            (4, Preferred { temporary: false }),
            (3, Preferred { temporary: true }),
            (2, Deprecated { temporary: false }),
            (1, Deprecated { temporary: true }),
        ]
        .map(|(suffix, state)| {
            (
                format!("{prefix}::{suffix}").parse::<IpAddr>().unwrap(),
                state,
            )
        })
    });
    for pair in groups.iter().flat_map(|scope| scope.windows(2)) {
        let older = Some(pair[1].0);
        assert_eq!(
            network::best_address(pair.iter().copied().rev(), older),
            Some(pair[0].0)
        );
    }
    let (a, stable) = groups[0][0];
    let b = groups[0][1].0;
    assert_eq!(
        network::best_address([(a, stable), (b, stable)].into_iter(), Some(a)),
        Some(a)
    );
    assert_eq!(
        network::best_address([(a, Unusable), (b, Unknown)].into_iter(), Some(a)),
        Some(b)
    );
    assert_eq!(
        network::best_address([(a, Unusable)].into_iter(), None),
        None
    );
}

#[tokio::test(start_paused = true)]
async fn interface_changes_update_the_factory_and_only_rebind_affected_addresses() {
    RootCerts::set([CertificateDer::from(DHTTP_ROOT_CA_DER)]).unwrap();
    NameServices::global().unwrap();
    let network = Arc::new(network::Network::default());
    let _watcher = network.launch_netio().await.unwrap();
    let dock = Dock::global();
    // A real LLA must be bound on its own link, independently of ::1.
    for nic in netwatcher::list_interfaces()
        .unwrap()
        .values()
        .filter(|nic| nic.ipv6_ips().any(|ip| ip.is_loopback()))
    {
        if let Some(lla) = nic.ipv6_ips().find(|ip| ip.is_unicast_link_local()) {
            let addr = ArcAddrBook::global()
                .mdns_query((*lla).into(), nic.index)
                .unwrap();
            assert_eq!(dock.find_socket(addr).unwrap().ifindex(), nic.index);
        }
    }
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

    // Adding a GUA must not interrupt recovery of the same interface's ULA.
    let mut nic = update.interfaces[&index].clone();
    nic.index += 100;
    let ula = IpRecord {
        ip: "fd00::1".parse().unwrap(),
        prefix_len: 64,
    };
    let gua = IpRecord {
        ip: "2606:4700::a".parse().unwrap(),
        prefix_len: 64,
    };
    nic.ips = vec![ula.clone()];
    update.diff = UpdateDiff::default();
    update.diff.added.insert(nic.index, nic.clone());
    update.interfaces.insert(nic.index, nic.clone());
    network.apply(&update);
    assert_eq!(attempts.try_recv().unwrap(), ula.ip);
    update.diff = UpdateDiff::default();
    update
        .diff
        .modified
        .entry(nic.index)
        .or_default()
        .addrs_added
        .push(gua.clone());
    update
        .interfaces
        .get_mut(&nic.index)
        .unwrap()
        .ips
        .push(gua.clone());
    network.apply(&update);
    assert_eq!(attempts.try_recv().unwrap(), gua.ip);
    tokio::time::sleep(Duration::from_millis(3100)).await;
    let retries: std::collections::HashSet<_> =
        std::iter::from_fn(|| attempts.try_recv().ok()).collect();
    assert_eq!(retries, [extra_ip, ula.ip, gua.ip].into());

    // Removing the ULA stops only that retry. A second GUA shares the existing slot.
    let second = IpRecord {
        ip: "2606:4700::1".parse().unwrap(),
        prefix_len: 64,
    };
    update.interfaces.get_mut(&nic.index).unwrap().ips = vec![gua.clone(), second.clone()];
    let diff = update.diff.modified.get_mut(&nic.index).unwrap();
    diff.addrs_removed = vec![ula.clone()];
    diff.addrs_added = vec![second];
    network.apply(&update);
    assert!(attempts.try_recv().is_err());
    tokio::time::sleep(Duration::from_millis(3100)).await;
    let retries: std::collections::HashSet<_> =
        std::iter::from_fn(|| attempts.try_recv().ok()).collect();
    assert_eq!(retries, [extra_ip, gua.ip].into());

    // Identical link-local IPs on different interfaces need separate scoped sockets.
    let (tx, mut links) = tokio::sync::mpsc::unbounded_channel();
    dock.with_socket_factory(Arc::new(move |addr| {
        if let std::net::SocketAddr::V6(addr) = addr
            && addr.ip().is_unicast_link_local()
        {
            tx.send(addr.scope_id()).unwrap();
        }
        Err(io::ErrorKind::AddrNotAvailable.into())
    }));
    let lla = IpRecord {
        ip: "fe80::1234".parse().unwrap(),
        prefix_len: 64,
    };
    let first = nic.index;
    let second = first + 1;
    update.diff = UpdateDiff::default();
    update
        .interfaces
        .get_mut(&first)
        .unwrap()
        .ips
        .extend([ula.clone(), lla.clone()]);
    update.diff.modified.entry(first).or_default().addrs_added = vec![ula, lla.clone()];
    nic.index = second;
    nic.ips = vec![lla];
    update.diff.added.insert(second, nic.clone());
    update.interfaces.insert(second, nic);
    network.apply(&update);
    let mut zones = std::iter::from_fn(|| links.try_recv().ok()).collect::<Vec<_>>();
    zones.sort_unstable();
    assert_eq!(zones, [first, second]);
    update.diff = UpdateDiff::default();
    update
        .diff
        .removed
        .insert(second, update.interfaces.remove(&second).unwrap());
    network.apply(&update);
    tokio::time::sleep(Duration::from_millis(3100)).await;
    assert_eq!(links.try_recv().unwrap(), first);
    assert!(links.try_recv().is_err());
}
