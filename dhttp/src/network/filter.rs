use std::net::IpAddr;

use dquic::dbasis::net::{Ipv4AddrExt, addr::Routable};
use netwatcher::Interface;

use super::ipv6::Status;

pub(crate) fn filter_eligible(nic: &Interface) -> impl Iterator<Item = IpAddr> {
    let records = if skip_interface(nic) {
        &[]
    } else {
        nic.ips.as_slice()
    };
    records
        .iter()
        .map(|record| record.ip)
        .filter(|ip| match ip {
            IpAddr::V4(a) => a.is_unicast() && !a.is_link_local(),
            IpAddr::V6(a) => {
                a.is_loopback()
                    || a.is_unicast_link_local()
                    || a.is_unique_local()
                    || a.is_globally_routable()
            }
        })
}

fn skip_interface(nic: &Interface) -> bool {
    // Explicit names take precedence over both automatic exclusions and DHTTP_NIC_NAMES.
    if std::env::var("DHTTP_ACTIVE_INTERFACES").is_ok_and(|list| {
        list.split([',', '\n'])
            .map(str::trim)
            .any(|name| !name.is_empty() && name == nic.name)
    }) {
        return false;
    }

    let name = nic.name.to_ascii_lowercase();
    let virtual_device = [
        "docker",
        "veth",
        "podman",
        "cni",
        "virbr",
        "vmnet",
        "vboxnet",
        "thunderbolt bridge",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
        || name
            .strip_prefix("br-")
            .is_some_and(|s| s.len() == 12 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        || cfg!(target_vendor = "apple")
            && (name
                .strip_prefix("bridge")
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
                || ["awdl", "llw", "vmenet"]
                    .iter()
                    .any(|p| name.starts_with(p)))
        || cfg!(windows)
            && [
                "dockernat",
                "dockerdesktop",
                "wsl",
                "default switch",
                "host-only",
            ]
            .iter()
            .any(|p| name.contains(p));
    nic.index == 0
        || virtual_device
        || nic
            .ipv4_ips()
            .any(|a| matches!(a.octets(), [198, 18 | 19, _, _]))
        || std::env::var("DHTTP_NIC_NAMES")
            .is_ok_and(|list| !list.is_empty() && !list.split(',').any(|s| s.trim() == nic.name))
}

pub(crate) fn best_address(
    candidates: impl Iterator<Item = (IpAddr, Status)>,
    current: Option<IpAddr>,
) -> Option<IpAddr> {
    candidates
        .filter(|(_, state)| *state != Status::Unusable)
        .min_by_key(|&(ip, state)| {
            let public_v4 = matches!(ip, IpAddr::V4(a) if current != Some(ip) && !a.is_private());
            (public_v4, state, current != Some(ip), ip)
        })
        .map(|(ip, _)| ip)
}
