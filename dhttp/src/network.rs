mod boot;
mod filter;
pub(crate) mod ipv6;
mod mdns;
mod watch;

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    sync::{Arc, Mutex, RwLock},
};

use dquic::UdpSocket;
use tokio::time::Instant;

pub(crate) use filter::{best_address, filter_eligible};

#[derive(Default)]
pub(crate) struct Network {
    // Dock calls the factory synchronously while we hold the bindings lock.
    // Port zero keeps the zone of an IPv6 link-local address in the lookup key.
    ifindices: RwLock<HashMap<SocketAddr, u32>>,
    bindings: Mutex<HashMap<NicAndIpClass, BindState>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum NicAndIpClass {
    V4(u32),
    Gua(u32),
    Ula(u32),
    Lla(u32),
    Nla(u32),
}

impl NicAndIpClass {
    fn new(index: u32, ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4(index),
            IpAddr::V6(addr) if addr.is_loopback() => Self::Nla(index),
            IpAddr::V6(addr) if addr.is_unicast_link_local() => Self::Lla(index),
            IpAddr::V6(addr) if addr.is_unique_local() => Self::Ula(index),
            IpAddr::V6(_) => Self::Gua(index),
        }
    }
}

fn local_addr(index: u32, ip: IpAddr) -> SocketAddr {
    match ip {
        IpAddr::V6(a) if a.is_unicast_link_local() => SocketAddrV6::new(a, 0, 0, index).into(),
        _ => SocketAddr::new(ip, 0),
    }
}

enum BindState {
    // Dock keeps only a weak reference while waiting for packets.
    Living {
        socket: Arc<UdpSocket>,
        created_at: Instant,
    },
    Reviving {
        ip: IpAddr,
        died_at: Instant,
    },
}

impl BindState {
    fn ip(&self) -> IpAddr {
        match self {
            Self::Living { socket, .. } => socket.address().ip(),
            Self::Reviving { ip, .. } => *ip,
        }
    }
}
