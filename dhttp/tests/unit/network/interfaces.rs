use super::*;

#[test]
fn interface_snapshot_filters_unusable_ips_and_preserves_ipv6_scope() {
    let snapshot = HashMap::from([
        (
            7,
            netwatcher::Interface {
                index: 7,
                name: "test7".into(),
                hw_addr: String::new(),
                ips: [
                    "0.0.0.0",
                    "::",
                    "224.0.0.1",
                    "255.255.255.255",
                    "ff02::1",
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
    let current = interfaces(&snapshot);
    let addresses: std::collections::HashSet<_> = current.iter().map(|key| key.addr).collect();
    assert_eq!(
        addresses,
        [
            "127.0.0.1:0",
            "192.168.1.2:0",
            "169.254.1.2:0",
            "[fe80::1234%7]:0",
            "[2001:db8::1]:0",
            "[::1]:0"
        ]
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
        let current = interfaces(&HashMap::from([(7, interface)]));
        assert_eq!(current.len(), 4, "interface {name:?}");
        assert!(current.iter().all(|key| key.name == name && key.index == 7));
        assert!(
            current
                .iter()
                .any(|key| key.addr == "[fe80::1%7]:0".parse().unwrap())
        );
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
                "cni0",
                "flannel.1",
                "kube-ipvs0",
                "virbr0",
                "virbr0-nic",
                "dummy0",
                "ifb0",
            ],
        ),
        (
            &["windows"],
            &[
                "vEthernet (Default Switch)",
                "vEthernet (DockerNAT)",
                "vEthernet (WSL)",
                "vEthernet (WSL (Hyper-V firewall))",
                "VMware Network Adapter VMnet1",
                "VMware Network Adapter VMnet8",
                "VirtualBox Host-Only Ethernet Adapter",
                "VirtualBox Host-Only Ethernet Adapter #2",
                "VirtualBox Host-Only Network",
                "VirtualBox Host-Only Network #3",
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
            let current = interfaces(&HashMap::from([(7, interface)]));
            assert_eq!(
                current.len(),
                if excluded_on.contains(&std::env::consts::OS) {
                    0
                } else {
                    3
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
fn identical_ipv6_link_local_addresses_keep_distinct_interface_scopes() {
    let snapshot = [7, 11].map(|index| {
        (
            index,
            netwatcher::Interface {
                index,
                name: format!("device{index}"),
                hw_addr: String::new(),
                // Duplicate OS records collapse within a device, never across devices.
                ips: vec![
                    netwatcher::IpRecord {
                        ip: "fe80::1".parse().unwrap(),
                        prefix_len: 64,
                    };
                    2
                ],
            },
        )
    });
    let current = interfaces(&snapshot.into());
    assert_eq!(current.len(), 2);
    for key in current.iter() {
        let SocketAddr::V6(addr) = key.addr else {
            panic!("expected an IPv6 binding");
        };
        assert_eq!(addr.scope_id(), key.index);
    }
}

#[tokio::test]
async fn late_bootstrap_adds_one_binding_and_returning_interface_reuses_it() {
    let topology = qprotocol::topology::Topology::new(
        Arc::new(qprotocol::StunProtocol::new()),
        Arc::new(qprotocol::ForwardProtocol::new()),
        Arc::new(qprotocol::QuicProtocol::new()),
    );
    let dock = Dock::new(Arc::new(topology));
    // Model two devices with the same private address using local UDP sockets.
    let indices = Arc::new(std::sync::Mutex::new(Vec::new()));
    dock.with_socket_factory(Arc::new({
        let indices = indices.clone();
        move |_| {
            indices.lock().unwrap().push(BIND_INDEX.with(|i| *i));
            UdpSocket::bind("127.0.0.1:0".parse().unwrap(), 0)
        }
    }));
    let desired: HashSet<_> = [7, 11]
        .into_iter()
        .map(|index| InterfaceAddress {
            name: format!("nic{index}"),
            index,
            hw_addr: String::new(),
            addr: "192.0.2.1:0".parse().unwrap(),
        })
        .collect();
    let mut bindings = Vec::new();
    let (tx, snapshot) = watch::channel(Vec::new());
    let scan = |bindings: &mut Vec<Binding>, desired: &HashSet<_>| {
        assert!(!reconcile(&dock, bindings, &tx, desired).unwrap());
    };
    scan(&mut bindings, &desired);
    let first = snapshot.borrow().clone();
    assert_eq!(first.len(), 2);
    let agent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(agent_addr) = agent.local_addr().unwrap() else {
        unreachable!()
    };
    dock.bootstrap4([agent_addr]);
    scan(&mut bindings, &desired);
    assert_eq!(snapshot.borrow().len(), 4);
    scan(&mut bindings, &HashSet::new());
    assert!(snapshot.borrow().is_empty());
    scan(&mut bindings, &desired);
    assert_eq!(snapshot.borrow().len(), 4);
    for (bound, original) in first {
        assert!(Weak::ptr_eq(
            &original,
            &Arc::downgrade(&dock.find_socket(bound.address).unwrap())
        ));
    }
    let mut used = indices.lock().unwrap().clone();
    used.sort_unstable();
    assert_eq!(used, [7, 7, 11, 11]);
}
