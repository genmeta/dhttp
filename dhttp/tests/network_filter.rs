// Use the production filter without publishing a network configuration API.
#[path = "../src/lib.rs"]
pub mod implementation;
pub use implementation::*;

use netwatcher::{Interface, IpRecord};
use std::net::IpAddr;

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
