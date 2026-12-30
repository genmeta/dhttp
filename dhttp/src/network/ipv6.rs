//! Why DHTTP reads IPv6 address flags before binding UDP sockets.
//!
//! DHTTP binds each socket to a specific local IP. For IPv4 we keep one
//! binding per interface. On a typical LAN, a socket bound to a private IPv4
//! address can reach local peers directly and Internet peers through NAT.
//!
//! For direct IPv6 routes, dquic pairs addresses of the same class. A peer
//! discovered via its link-local address needs a link-local socket on our
//! end, even if we already have a global address on that interface. DHTTP
//! therefore listens on one usable address per class on each interface
//! where that class is available.
//!
//! - GUA (global unicast) provides a candidate route to Internet peers.
//! - ULA (unique local) serves peers on a privately routed network.
//! - LLA (link-local) serves peers on the same link. The interface index
//!   distinguishes identical addresses on different links.
//! - NLA is DHTTP's name for the node-local loopback address `::1`.
//!
//! The address bits identify the class. Choosing a listener within that
//! class also requires OS state. For example, one interface may list a
//! stable GUA, a rotating temporary GUA and a new GUA still undergoing
//! duplicate address detection. Picking the first entry can cause needless
//! rebinds or select an address that is not ready to use.
//!
//! For non-loopback IPv6 addresses, `lookup` translates OS flags into
//! `Status`. `best_address` excludes `Unusable` candidates and ranks the
//! rest in order of preference. `Preferred` comes first, `Deprecated` remains
//! a valid fallback, and `Unknown` is a last resort when flags are unavailable.
//! Within the same lifetime state, stable addresses outrank temporary ones.
//! Ties favor the current binding to avoid reopening a healthy socket.

use std::{io, net::Ipv6Addr};

use netwatcher::Interface;

// Declaration order is the preference within one IPv6 scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Status {
    Preferred { temporary: bool },
    Deprecated { temporary: bool },
    Unknown,
    Unusable,
}

impl Status {
    fn available(deprecated: bool, temporary: bool) -> Self {
        if deprecated {
            Self::Deprecated { temporary }
        } else {
            Self::Preferred { temporary }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn lookup() -> impl FnMut(&Interface, Ipv6Addr) -> Status {
    // One RTM_GETADDR dump per update, only if we encounter non-loopback IPv6.
    let mut snapshot = None;
    move |nic, ip| {
        let states = snapshot.get_or_insert_with(|| {
            netlink_addresses().unwrap_or_else(|error| {
                tracing::debug!(%error, "cannot read IPv6 address flags");
                Default::default()
            })
        });
        states
            .get(&(nic.index, ip))
            .copied()
            .unwrap_or(Status::Unknown)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn netlink_addresses() -> io::Result<std::collections::HashMap<(u32, Ipv6Addr), Status>> {
    use netlink_packet_core::{
        NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
    };
    use netlink_packet_route::{
        AddressFamily, RouteNetlinkMessage,
        address::{AddressAttribute, AddressFlags, AddressMessage},
    };
    use socket2::{Domain, Protocol, Socket, Type};
    use std::{io::Read, net::IpAddr, time::Duration};

    let mut socket = Socket::new(
        Domain::from(libc::AF_NETLINK),
        Type::DGRAM,
        Some(Protocol::from(libc::NETLINK_ROUTE)),
    )?;
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    let mut address = AddressMessage::default();
    address.header.family = AddressFamily::Inet6;
    let mut request = NetlinkMessage::from(RouteNetlinkMessage::GetAddress(address));
    request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.finalize();
    let mut buf = vec![0; 65536];
    let len = request.buffer_len();
    request.serialize(&mut buf[..len]);
    socket.send(&buf[..len])?;

    let mut states = std::collections::HashMap::new();
    loop {
        let size = socket.read(&mut buf)?;
        if size == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut data = &buf[..size];
        while !data.is_empty() {
            let msg = NetlinkMessage::<RouteNetlinkMessage>::deserialize(data)
                .map_err(io::Error::other)?;
            if msg.header.flags & NLM_F_DUMP_INTR != 0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            data = &data[msg.header.length as usize..];
            let row = match msg.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(row)) => row,
                NetlinkPayload::Done(done) if done.code == 0 => return Ok(states),
                NetlinkPayload::Done(done) => return Err(io::Error::from_raw_os_error(-done.code)),
                NetlinkPayload::Error(err) => return Err(err.to_io()),
                _ => continue,
            };
            let mut flags = AddressFlags::from_bits_retain(row.header.flags.bits().into());
            let mut ip = None;
            for attr in row.attributes {
                match attr {
                    AddressAttribute::Local(IpAddr::V6(local)) => ip = Some(local),
                    AddressAttribute::Address(IpAddr::V6(addr)) if ip.is_none() => ip = Some(addr),
                    AddressAttribute::Flags(value) => flags = value,
                    _ => {}
                }
            }
            if let Some(ip) = ip {
                let state = if flags.intersects(
                    AddressFlags::Tentative | AddressFlags::Dadfailed | AddressFlags::Optimistic,
                ) {
                    Status::Unusable
                } else {
                    // IFA_F_SECONDARY is IFA_F_TEMPORARY for IPv6.
                    Status::available(
                        flags.contains(AddressFlags::Deprecated),
                        flags.contains(AddressFlags::Secondary),
                    )
                };
                states.insert((row.header.index, ip), state);
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn lookup() -> impl FnMut(&Interface, Ipv6Addr) -> Status {
    |nic, ip| {
        address_status(nic, ip).unwrap_or_else(|error| {
            tracing::debug!(%ip, %error, "cannot read IPv6 address flags");
            Status::Unknown
        })
    }
}

#[cfg(windows)]
fn address_status(nic: &Interface, ip: Ipv6Addr) -> io::Result<Status> {
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{GetUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW},
        Networking::WinSock::*,
    };
    let mut row = MIB_UNICASTIPADDRESS_ROW {
        InterfaceIndex: nic.index,
        Address: SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                Anonymous: SOCKADDR_IN6_0 {
                    sin6_scope_id: if ip.is_unicast_link_local() {
                        nic.index
                    } else {
                        0
                    },
                },
                ..Default::default()
            },
        },
        ..Default::default()
    };
    // SAFETY: row specifies the interface index and a complete IPv6 address.
    let error = unsafe { GetUnicastIpAddressEntry(&mut row) };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    if row.ValidLifetime == 0
        || row.SkipAsSource != 0
        || (row.DadState != IpDadStatePreferred && row.DadState != IpDadStateDeprecated)
    {
        return Ok(Status::Unusable);
    }
    Ok(Status::available(
        row.DadState == IpDadStateDeprecated || row.PreferredLifetime == 0,
        row.PrefixOrigin == IpPrefixOriginRouterAdvertisement
            && row.SuffixOrigin == IpSuffixOriginRandom,
    ))
}

#[cfg(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
fn address_status(nic: &Interface, ip: Ipv6Addr) -> io::Result<Status> {
    use socket2::{Domain, Socket, Type};
    use std::os::fd::AsRawFd;

    // Darwin/BSD in6_ifreq. libc only exposes the macOS definition.
    #[repr(C)]
    union Data {
        address: libc::sockaddr_in6,
        flags: libc::c_int,
        icmp6_stats: [u64; 34],
    }
    #[repr(C)]
    struct Request {
        name: [u8; libc::IFNAMSIZ],
        data: Data,
    }
    #[cfg(target_os = "macos")]
    const _: () = assert!(size_of::<Request>() == size_of::<libc::in6_ifreq>());
    // SIOCGIFAFLAG_IN6 = _IOWR('i', 73, struct in6_ifreq).
    const FLAGS: libc::c_ulong = 0xc0006949 | (size_of::<Request>() as libc::c_ulong) << 16;
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
    // SAFETY: all-zero bytes are valid for the name and request union.
    let mut req: Request = unsafe { std::mem::zeroed() };
    let len = nic.name.len().min(req.name.len() - 1);
    req.name[..len].copy_from_slice(&nic.name.as_bytes()[..len]);
    // SAFETY: the ioctl accepts the initialized address and writes flags into the same union.
    let flags = unsafe {
        let addr = &mut req.data.address;
        addr.sin6_len = size_of::<libc::sockaddr_in6>() as u8;
        addr.sin6_family = libc::AF_INET6 as u8;
        addr.sin6_addr.s6_addr = ip.octets();
        if libc::ioctl(socket.as_raw_fd(), FLAGS, &mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
        req.data.flags
    };
    // Tentative, duplicated, detached or optimistic. Deprecated remains usable.
    if flags & 0x20e != 0 {
        return Ok(Status::Unusable);
    }
    Ok(Status::available(flags & 0x10 != 0, flags & 0x80 != 0))
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    windows,
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
)))]
fn address_status(_: &Interface, _: Ipv6Addr) -> io::Result<Status> {
    Ok(Status::Unknown)
}
