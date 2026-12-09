use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

use futures::FutureExt;
use tokio::sync::Notify;

#[derive(Debug)]
struct StunResolver {
    delayed: Family,
    ready: Notify,
    refreshed: AtomicBool,
}

impl std::fmt::Display for StunResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("test STUN resolver")
    }
}

impl Resolve for StunResolver {
    fn lookup<'a>(
        &'a self,
        hostname: &'a str,
        servname: &'a str,
        family: Option<Family>,
    ) -> qdns::ResolveFuture<'a> {
        assert_eq!((hostname, servname), ("nat.genmeta.net", "20002"));
        let family = family.expect("STUN lookups must specify an address family");
        async move {
            if family == self.delayed {
                self.ready.notified().await;
            }
            let address = match (family, self.refreshed.load(Ordering::Relaxed)) {
                (Family::V4, false) => "192.0.2.1:20002",
                (Family::V6, false) => "[2001:db8::1]:20002",
                (Family::V4, true) => "192.0.2.2:20002",
                (Family::V6, true) => "[2001:db8::2]:20002",
            };
            Ok(futures::stream::iter([(
                qdns::Source::System,
                EndpointAddr::direct(address.parse().unwrap()),
            )])
            .boxed())
        }
        .boxed()
    }
}

#[tokio::test]
async fn stun_bootstraps_each_address_family_and_refreshes_on_network_changes() {
    for delayed in [Family::V4, Family::V6] {
        let dock = Dock::new(Arc::new(qprotocol::topology::Topology::new(
            Arc::new(qprotocol::StunProtocol::new()),
            Arc::new(qprotocol::ForwardProtocol::new()),
            Arc::new(qprotocol::QuicProtocol::new()),
        )));
        let resolver = StunResolver {
            delayed,
            ready: Notify::new(),
            refreshed: AtomicBool::new(false),
        };
        let (updates, refresh) = watch::channel(());
        let discovery = discover_stun(&dock, &resolver, refresh);
        tokio::pin!(discovery);
        assert!(futures::poll!(&mut discovery).is_pending());

        let stun = dock.topology().stun();
        assert_eq!(stun.stun_servers4().is_empty(), delayed == Family::V4);
        assert_eq!(stun.stun_servers6().is_empty(), delayed == Family::V6);

        resolver.ready.notify_one();
        assert!(futures::poll!(&mut discovery).is_pending());
        assert_eq!(
            &*stun.stun_servers4(),
            &["192.0.2.1:20002".parse().unwrap()]
        );
        assert_eq!(
            &*stun.stun_servers6(),
            &["[2001:db8::1]:20002".parse().unwrap()]
        );

        resolver.refreshed.store(true, Ordering::Relaxed);
        resolver.ready.notify_one();
        updates.send(()).unwrap();
        assert!(futures::poll!(&mut discovery).is_pending());
        assert_eq!(
            &*stun.stun_servers4(),
            &["192.0.2.2:20002".parse().unwrap()]
        );
        assert_eq!(
            &*stun.stun_servers6(),
            &["[2001:db8::2]:20002".parse().unwrap()]
        );

        drop(updates);
        assert!(futures::poll!(&mut discovery).is_ready());
    }
}

#[test]
fn interface_snapshot_filters_unusable_addresses() {
    let snapshot = HashMap::from([
        (
            7,
            netwatcher::Interface {
                index: 7,
                name: "test7".into(),
                hw_addr: String::new(),
                ips: [
                    "0.0.0.0",
                    "0.1.2.3",
                    "224.0.0.1",
                    "240.0.0.1",
                    "255.255.255.255",
                    "ff02::1",
                    "fec0::1",
                    "::ffff:192.0.2.1",
                    "127.0.0.1",
                    "192.168.1.2",
                    "169.254.1.2",
                    "fe80::1234",
                    "2001:db8::1",
                    "::1",
                ]
                .map(|ip| netwatcher::IpRecord {
                    ip: ip.parse().unwrap(),
                    prefix_len: 0,
                })
                .into(),
            },
        ),
        (
            0,
            netwatcher::Interface {
                index: 0,
                name: "invalid".into(),
                hw_addr: String::new(),
                ips: vec![netwatcher::IpRecord {
                    ip: "10.0.0.1".parse().unwrap(),
                    prefix_len: 8,
                }],
            },
        ),
    ]);
    let current = interfaces(&snapshot, None);
    let addresses: std::collections::HashSet<_> = current.iter().map(|key| key.addr).collect();
    assert_eq!(
        addresses,
        ["127.0.0.1:0", "192.168.1.2:0", "[2001:db8::1]:0", "[::1]:0"]
            .map(|addr| addr.parse::<SocketAddr>().unwrap())
            .into()
    );
    assert!(
        current
            .iter()
            .all(|key| key.name == "test7" && key.index == 7)
    );
}

#[test]
fn explicit_nic_names_replace_default_interface_selection() {
    let virtual_nic = if env::consts::OS == "windows" {
        "VMware Network Adapter VMnet1"
    } else {
        "vmnet1"
    };
    let snapshot = [
        (7, "ethernet", ["10.0.0.1", "fe80::1"]),
        (8, "Ethernet", ["10.0.0.2", "fe80::2"]),
        (9, virtual_nic, ["192.168.1.1", "fe80::3"]),
        (10, "tun0", ["198.18.0.1", "192.168.2.1"]),
        (0, "invalid", ["10.0.0.3", "fe80::4"]),
    ]
    .map(|(index, name, ips)| {
        (
            index,
            netwatcher::Interface {
                index,
                name: name.into(),
                hw_addr: String::new(),
                ips: ips
                    .map(|ip| netwatcher::IpRecord {
                        ip: ip.parse().unwrap(),
                        prefix_len: 0,
                    })
                    .into(),
            },
        )
    })
    .into();
    let names = parse_nic_names(&format!(
        " ethernet, {virtual_nic}, , tun0, invalid, ethernet "
    ));
    let selected = select_interfaces(&snapshot, Some(&names), |_| HashSet::new());
    assert_eq!(
        selected
            .iter()
            .map(|key| (key.index, key.addr))
            .collect::<HashSet<_>>(),
        HashSet::from([
            (7, "10.0.0.1:0".parse().unwrap()),
            (9, "192.168.1.1:0".parse().unwrap()),
            (10, "192.168.2.1:0".parse().unwrap()),
        ])
    );
    for value in ["", ", ,", "missing"] {
        let names = parse_nic_names(value);
        assert!(select_interfaces(&snapshot, Some(&names), |_| HashSet::new()).is_empty());
    }
}

#[test]
fn interface_snapshot_preserves_platform_names_and_virtual_networks() {
    let names = [
        "p2p0",
        "",
        "lo",
        "lo0",
        "en0",
        // Raspberry Pi onboard, predictable, USB Ethernet/Wi-Fi and gadget names.
        "eth0",
        "eth1",
        "end0",
        "end1",
        "eno1",
        "enx001122aabbcc",
        "enp1s0u2",
        "usb0",
        "usb1",
        "wlx001122aabbcc",
        "wlan1",
        "bnep0",
        "lan0",
        "ens192",
        "enp3s0",
        "wlan0",
        "wlp2s0",
        "rmnet_data0",
        "pdp_ip0",
        "wwan0",
        "Ethernet",
        "Wi-Fi",
        "tun0",
        "tap0",
        "utun4",
        "wg0",
        "tailscale0",
        "ztabcdef",
        "br0",
        "vmbr0",
        "vmnet0",
        "vEthernet (External Switch)",
        "br-office",
        "docker-uplink",
        "veth-uplink",
        "veth",
        "cni",
        "以太网",
        "无线网络连接",
        "Ethernet 2",
        "Docker0",
        "bridge",
        "bridge-office",
        "bridge100-uplink",
        "awdl",
        "awdl-uplink",
        "llw",
        "llw0-uplink",
        "Bridge100",
    ];
    for name in names {
        for os in ["macos", "ios", "linux", "android", "windows", "freebsd"] {
            assert!(!excluded_interface(name, os), "interface {name:?} on {os}");
        }
        // Preserve other networks and prefix lookalikes, regardless of MAC visibility.
        let interface = netwatcher::Interface {
            index: 7,
            name: name.into(),
            hw_addr: String::new(),
            ips: ["192.168.1.2", "192.168.215.0", "fd00::1", "fe80::1"]
                .map(|ip| netwatcher::IpRecord {
                    ip: ip.parse().unwrap(),
                    prefix_len: 64,
                })
                .into(),
        };
        let current = interfaces(&HashMap::from([(7, interface)]), None);
        assert_eq!(current.len(), 3, "interface {name:?}");
        assert!(current.iter().all(|key| key.name == name && key.index == 7));
    }
}

#[test]
fn interface_snapshot_excludes_auxiliary_names_only_on_matching_platforms() {
    let cases: &[(&[&str], &[&str])] = &[
        (
            &["macos", "ios"],
            &[
                "bridge0",
                "bridge100",
                "bridge101",
                "awdl0",
                "awdl12",
                "llw0",
                "llw12",
                "nan0",
                "anpi0",
                "anpi1",
                "ap1",
                "feth0",
                "vmenet0",
                "gif0",
                "stf0",
                "pktap0",
            ],
        ),
        (
            &["macos", "ios", "linux", "android"],
            &["vboxnet0", "vboxnet12", "vmnet1", "vmnet8"],
        ),
        (
            &["linux", "android"],
            &[
                "docker0",
                "docker1",
                "docker_gwbridge",
                "podman0",
                "br-012345abcdef",
                "veth012abc",
                "veth0",
                "cali012abc",
                "lxc012abc",
                "cni0",
                "flannel.1",
                "kube-ipvs0",
                "kube-dummy-if",
                "nodelocaldns",
                "cilium_host",
                "cilium_net",
                "cilium_vxlan",
                "weave",
                "datapath",
                "virbr0",
                "virbr0-nic",
                "vnet0",
                "lxcbr0",
                "lxdbr0",
                "incusbr0",
                "nerdctl0",
                "cbr0",
                "mpqemubr0",
                "macvtap0",
                "ipvtap0",
                "dummy0",
                "ifb0",
                "sit0",
                "gre0",
                "vxlan0",
                "vxlan.1",
            ],
        ),
        (
            &["windows"],
            &[
                "vEthernet (Default Switch)",
                "vEthernet (Default Switch) #2",
                "vEthernet (DockerNAT)",
                "vEthernet (WSL)",
                "vEthernet (WSL (Hyper-V firewall))",
                "vEthernet (WSLCore)",
                "vEthernet (nat)",
                "vEthernet (HNS Internal NIC)",
                "vEthernet (DockerDesktopWSL)",
                "vEthernet (DockerDesktopVM)",
                "VMware Network Adapter VMnet1",
                "VMware Network Adapter VMnet8",
                "VMware Network Adapter VMnet8 #2",
                "VirtualBox Host-Only Ethernet Adapter",
                "VirtualBox Host-Only Ethernet Adapter #2",
                "VirtualBox Host-Only Network",
                "VirtualBox Host-Only Network #3",
                "Microsoft KM-TEST Loopback Adapter",
                "Npcap Loopback Adapter",
                "Teredo Tunneling Pseudo-Interface",
                "Bluetooth Network Connection",
                "蓝牙网络连接",
                "Local Area Connection* 1",
                "本地连接* 2",
                "VETHERNET (WSL)",
            ],
        ),
    ];
    for &(excluded_on, names) in cases {
        for &name in names {
            for os in ["macos", "ios", "linux", "android", "windows", "freebsd"] {
                assert_eq!(
                    excluded_interface(name, os),
                    excluded_on.contains(&os),
                    "{name:?} on {os}"
                );
            }
            let interface = netwatcher::Interface {
                index: 7,
                name: name.into(),
                hw_addr: String::new(),
                ips: ["192.168.215.0", "fd00::1", "fe80::1"]
                    .map(|ip| netwatcher::IpRecord {
                        ip: ip.parse().unwrap(),
                        prefix_len: 64,
                    })
                    .into(),
            };
            let current = interfaces(&HashMap::from([(7, interface)]), None);
            assert_eq!(
                current.len(),
                if excluded_on.contains(&std::env::consts::OS) {
                    0
                } else {
                    2
                },
                "interface {name:?}"
            );
        }
    }
}

#[test]
fn linux_preserves_generic_bridges_and_custom_interface_names() {
    // Raspberry Pi bridge/hotspot setups may put the host address on bridge0.
    for name in [
        "br0",
        "bridge0",
        "bridge100",
        "br-lan",
        "br-office",
        "br-deadbeef",
        "br-012345abcdeg",
        "docker-uplink",
        "docker",
        "veth-uplink",
        "veth",
        "cni",
        "virbr-office",
        "vmnet0",
        "vEthernet (External Switch)",
        "my-uplink",
    ] {
        assert!(!excluded_interface(name, "linux"), "{name}");
    }
}

#[test]
fn link_local_and_fake_ip_tunnels_are_skipped_and_routed_tunnels_are_kept() {
    let snapshot = [
        (7, vec!["169.254.1.2", "fe80::1"]),
        (11, vec!["100.64.1.2", "fe80::1"]),
        (12, vec!["fd00::1", "fe80::1"]),
        // Clash/Mihomo/Sing-box fake-IP TUN: skip both 198.18.0.0/15 and companion fake-IPv6.
        (13, vec!["198.18.0.1", "fdfe:dcba:9876::1", "fe80::1"]),
        (14, vec!["198.19.255.1"]),
    ]
    .map(|(index, ips)| {
        (
            index,
            netwatcher::Interface {
                index,
                name: format!("utun{index}"),
                hw_addr: String::new(),
                ips: ips
                    .into_iter()
                    .map(|ip| netwatcher::IpRecord {
                        ip: ip.parse().unwrap(),
                        prefix_len: 0,
                    })
                    .collect(),
            },
        )
    });
    let current = interfaces(&snapshot.into(), None);
    let addresses: HashSet<_> = current.iter().map(|key| (key.index, key.addr)).collect();
    assert_eq!(
        addresses,
        HashSet::from([
            (11, "100.64.1.2:0".parse().unwrap()),
            (12, "[fd00::1]:0".parse().unwrap()),
        ])
    );
}

#[test]
fn temporary_and_unusable_ipv6_addresses_are_filtered_properly() {
    let stable = "2001:db8:1::1";
    let temporary = "2001:db8:1::2";
    let only_temporary = "2001:db8:2::1";
    let unknown = "2001:db8:2::2";
    let deprecated = "2001:db8:2::3";
    let other_interface = "2001:db8:1::3";
    let snapshot = [
        (
            7,
            vec![temporary, stable, only_temporary, unknown, deprecated],
        ),
        (11, vec![other_interface]),
    ]
    .map(|(index, ips)| {
        (
            index,
            netwatcher::Interface {
                index,
                name: format!("nic{index}"),
                hw_addr: String::new(),
                ips: ips
                    .into_iter()
                    .map(|ip| netwatcher::IpRecord {
                        ip: ip.parse().unwrap(),
                        prefix_len: 64,
                    })
                    .collect(),
            },
        )
    });
    let stable: Ipv6Addr = stable.parse().unwrap();
    let unknown: Ipv6Addr = unknown.parse().unwrap();
    let deprecated: Ipv6Addr = deprecated.parse().unwrap();
    let selected = select_interfaces(&snapshot.into(), None, |interface| {
        skipped_ipv6_addresses(interface, |_, ip| {
            if ip == unknown {
                None
            } else if ip == deprecated {
                Some(Ipv6State::Unusable)
            } else if ip == stable {
                Some(Ipv6State::Usable)
            } else {
                Some(Ipv6State::Temporary)
            }
        })
    });
    assert_eq!(
        selected
            .into_iter()
            .map(|key| (key.index, key.addr.ip()))
            .collect::<HashSet<_>>(),
        HashSet::from([
            (7, stable.into()),
            (7, only_temporary.parse().unwrap()),
            (7, unknown.into()),
            (11, other_interface.parse().unwrap()),
        ])
    );
}

#[tokio::test]
async fn reconcile_publishes_sorted_bindings_and_preserves_healthy_sockets() {
    let topology = qprotocol::topology::Topology::new(
        Arc::new(qprotocol::StunProtocol::new()),
        Arc::new(qprotocol::ForwardProtocol::new()),
        Arc::new(qprotocol::QuicProtocol::new()),
    );
    let dock = Dock::new(Arc::new(topology));
    dock.with_socket_factory(Arc::new(|_| {
        let index = BIND_INDEX.try_with(|index| *index).unwrap_or(0);
        UdpSocket::bind("127.0.0.1:0".parse().unwrap(), index)
    }));
    let foreign = dock
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();

    // Two devices can have the same IP address.
    let [first, second, third] = [
        (7, "nic7", "192.0.2.1:0"),
        (11, "nic1", "192.0.2.1:0"),
        (11, "nic1", "192.0.2.2:0"),
    ]
    .map(|(index, name, addr)| InterfaceAddress {
        name: name.into(),
        index,
        addr: addr.parse().unwrap(),
    });
    let all = HashSet::from([first.clone(), second.clone(), third.clone()]);
    let (commands, _requests) = mpsc::unbounded_channel();
    let interfaces = Interfaces {
        commands,
        bindings: Arc::new(Mutex::new(HashMap::new())),
        bindings_tx: watch::Sender::new(Arc::from([])),
        tasks: Mutex::new(None),
    };
    let mut watcher = interfaces.watch_bindings().unwrap();
    assert!(watcher.borrow().is_empty());
    let reconcile = |desired: &HashSet<InterfaceAddress>| {
        reconcile(
            &dock,
            &interfaces.bindings,
            desired,
            &interfaces.bindings_tx,
        )
    };

    reconcile(&all);
    let (first_socket, second_socket, third_socket) = {
        let bindings = interfaces.bindings.lock().unwrap();
        (
            bindings[&first].clone(),
            bindings[&second].clone(),
            bindings[&third].clone(),
        )
    };
    let first_bound = first_socket.address();
    assert_eq!(first_socket.ifindex(), 7);
    assert_eq!(second_socket.ifindex(), 11);

    let mut same_device = [second_socket.address(), third_socket.address()];
    same_device.sort_unstable();
    let expected = [
        NetworkBinding {
            device: second.name.clone(),
            address: same_device[0],
        },
        NetworkBinding {
            device: third.name.clone(),
            address: same_device[1],
        },
        NetworkBinding {
            device: first.name.clone(),
            address: first_bound,
        },
    ];
    assert!(watcher.has_changed().unwrap());
    assert_eq!(watcher.borrow_and_update().as_ref(), &expected);
    assert_eq!(interfaces.active_bindings().unwrap(), expected);

    reconcile(&all);
    assert!(!watcher.has_changed().unwrap());

    reconcile(&HashSet::from([second.clone(), third.clone()]));
    assert!(watcher.has_changed().unwrap());
    assert_eq!(watcher.borrow_and_update().as_ref(), &expected[..2]);
    assert!(!interfaces.bindings.lock().unwrap().contains_key(&first));
    assert!(dock.find_socket(first_bound).is_none());
    assert!(
        dock.topology()
            .quic()
            .find_socket(qbase::net::addr::EndpointAddr::direct(first_bound))
            .is_none()
    );
    assert!(registered_socket(&dock, &second_socket).is_some());
    assert!(dock.find_socket(foreign.socket().address()).is_some());

    reconcile(&all);
    assert!(watcher.has_changed().unwrap());
    let bindings = interfaces.bindings.lock().unwrap();
    assert_eq!(bindings.len(), 3);
    assert!(!Arc::ptr_eq(&bindings[&first], &first_socket));
    assert!(Arc::ptr_eq(&bindings[&second], &second_socket));
}
