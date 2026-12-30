use std::net::IpAddr;

use dquic::{
    NameServices, UdpSocket,
    dbasis::{EndpointAddr, Scope},
};

fn internal_addr(socket: &UdpSocket) -> Option<(u32, IpAddr)> {
    let addr = socket.address();
    (EndpointAddr::direct(addr).scope() == Some(Scope::Internal))
        .then(|| (socket.ifindex(), addr.ip()))
}

pub(super) fn mdns_join(socket: &UdpSocket) {
    if let Some((index, ip)) = internal_addr(socket)
        && let Err(e) = NameServices::global().and_then(|ns| ns.mdns().join(index, ip))
    {
        tracing::warn!(index, %ip, "cannot join mDNS: {e}");
    }
}

pub(super) fn mdns_leave(socket: &UdpSocket) {
    if let Some((index, ip)) = internal_addr(socket)
        && let Err(e) = NameServices::global().and_then(|ns| ns.mdns().leave(index, ip))
    {
        tracing::warn!(index, %ip, "cannot leave mDNS: {e}");
    }
}
