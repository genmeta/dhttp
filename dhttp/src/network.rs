use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};

use dquic::{
    Dock, NameServices, RootCerts, UdpSocket,
    dbasis::net::{AddrFamily, Family},
    qtls::TlsConfigError,
};
use netwatcher::{Interface, async_adapter::Tokio};
use tokio::{sync::OnceCell, task::JoinHandle};

use crate::{CertificateDer, DHTTP_ROOT_CA_DER, Error, H3EndpointRegistry, Result};

static NETWORK: OnceCell<Arc<Mutex<Network>>> = OnceCell::const_new();
static WATCHER: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

// The Dock factory accepts only a socket address. Scope the index to this synchronous bind.
tokio::task_local! { static BIND_INDEX: u32; }

#[derive(Default)]
struct Network {
    sockets: HashMap<SocketAddr, Arc<UdpSocket>>,
    joined: HashMap<(u32, Family), IpAddr>,
}

pub(crate) fn ensure_roots() -> Result<()> {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap();
    match RootCerts::certificates() {
        Ok(_) => Ok(()),
        Err(TlsConfigError::RootCertsNotSet) => {
            Ok(RootCerts::set([CertificateDer::from(DHTTP_ROOT_CA_DER)])?)
        }
        Err(e) => Err(e.into()),
    }
}

/// Initialize discovery and apply the first interface list before returning.
pub async fn init() -> Result<()> {
    NETWORK.get_or_try_init(Network::init).await?;
    running()
}

pub(crate) fn running() -> Result<()> {
    if NETWORK.get().is_none() {
        return Err(Error::NetworkNotInitialized);
    }
    if WATCHER
        .lock()
        .unwrap()
        .as_ref()
        .is_none_or(JoinHandle::is_finished)
    {
        return Err(Error::Stopped);
    }
    Ok(())
}

pub async fn refresh() -> Result<()> {
    let network = NETWORK.get().ok_or(Error::NetworkNotInitialized)?;
    let watcher = WATCHER.lock().unwrap();
    if watcher.is_none() {
        return Err(Error::Stopped);
    }
    apply(
        network,
        &netwatcher::list_interfaces().map_err(io::Error::other)?,
    );
    Ok(())
}

/// Stop listening and release only the bindings owned by dhttp.
pub async fn shutdown() -> Result<()> {
    let Some(network) = NETWORK.get() else {
        return Ok(());
    };
    let Some(task) = WATCHER.lock().unwrap().take() else {
        return Ok(());
    };
    task.abort();
    let _ = task.await;
    H3EndpointRegistry::global().clear();
    Dock::global().on_socket_closed(Arc::new(|_, _| {}));
    apply(network, &HashMap::new());
    Ok(())
}

impl Network {
    async fn init() -> Result<Arc<Mutex<Self>>> {
        ensure_roots()?;
        NameServices::global()?;
        let dock = Dock::global();
        let mut watcher =
            netwatcher::watch_interfaces_async::<Tokio>().map_err(io::Error::other)?;
        let initial = watcher.changed().await;
        let network = Arc::new(Mutex::new(Self::default()));
        dock.with_socket_factory(Arc::new(|addr| {
            UdpSocket::bind(addr, BIND_INDEX.try_with(|i| *i).unwrap_or(0))
        }));
        let on_close = network.clone();
        dock.on_socket_closed(Arc::new(move |addr, cause| {
            on_close.lock().unwrap().on_closed(addr, cause);
        }));
        apply(&network, &initial.interfaces);
        let watched = network.clone();
        *WATCHER.lock().unwrap() = Some(tokio::spawn(async move {
            loop {
                let update = watcher.changed().await;
                apply(&watched, &update.interfaces);
            }
        }));
        tokio::spawn(async {
            match tokio::net::lookup_host("nat.genmeta.net:20002").await {
                Ok(addrs) => {
                    let mut v4 = Vec::new();
                    let mut v6 = Vec::new();
                    for addr in addrs {
                        match addr {
                            SocketAddr::V4(a) => v4.push(a),
                            SocketAddr::V6(a) => v6.push(a),
                        }
                    }
                    if WATCHER.lock().unwrap().is_some() {
                        if !v4.is_empty() {
                            dock.bootstrap4(v4);
                        }
                        if !v6.is_empty() {
                            dock.bootstrap6(v6);
                        }
                    }
                }
                Err(e) => tracing::warn!("STUN bootstrap failed: {e}"),
            }
        });
        Ok(network)
    }

    fn update(&mut self, interfaces: &HashMap<u32, Interface>) -> Vec<Arc<UdpSocket>> {
        let mut wanted: HashSet<_> = interfaces
            .values()
            .flat_map(|nic| addresses(nic).into_iter().map(|ip| (nic.index, ip)))
            .collect();
        let retired = self
            .sockets
            .extract_if(|addr, s| !wanted.remove(&(s.ifindex(), addr.ip())))
            .map(|(_, s)| s)
            .collect();
        for (index, ip) in wanted {
            self.bind(index, ip);
        }
        let groups: HashSet<_> = self
            .joined
            .keys()
            .copied()
            .chain(
                self.sockets
                    .values()
                    .map(|s| (s.ifindex(), s.address().family())),
            )
            .collect();
        for (index, family) in groups {
            self.sync_mdns(index, family);
        }
        retired
    }

    fn on_closed(&mut self, addr: SocketAddr, cause: io::Error) {
        if Dock::global().find_socket(addr).is_some() {
            return;
        }
        let Some(old) = self.sockets.remove(&addr) else {
            return;
        };
        let index = old.ifindex();
        tracing::warn!(%addr, %cause, "UDP socket closed");
        match netwatcher::list_interfaces() {
            Ok(nics)
                if nics
                    .get(&index)
                    .is_some_and(|nic| addresses(nic).contains(&addr.ip())) =>
            {
                self.bind(index, addr.ip())
            }
            Err(e) => tracing::warn!("cannot check local interfaces: {e}"),
            _ => {}
        }
        self.sync_mdns(index, addr.family());
    }

    fn bind(&mut self, index: u32, ip: IpAddr) {
        match BIND_INDEX.sync_scope(index, || Dock::global().use_socket(SocketAddr::new(ip, 0))) {
            Ok(socket) => {
                self.sockets.insert(socket.address(), socket);
            }
            Err(e) => tracing::warn!(%index, %ip, "cannot bind UDP socket: {e}"),
        }
    }

    fn sync_mdns(&mut self, index: u32, family: Family) {
        let key = (index, family);
        let next = self
            .sockets
            .values()
            .filter(|s| s.ifindex() == index && s.address().family() == family)
            .map(|s| s.address().ip())
            .min_by_key(|ip| {
                (
                    !match ip {
                        IpAddr::V4(a) => a.is_private(),
                        IpAddr::V6(a) => a.is_unique_local(),
                    },
                    *ip,
                )
            });
        let old = self.joined.get(&key).copied();
        if old == next {
            return;
        }
        let mdns = NameServices::global()
            .expect("initialized before binding")
            .mdns();
        if let Some(ip) = old {
            if let Err(e) = mdns.leave(index, ip) {
                tracing::warn!(%index, %ip, "cannot leave mDNS: {e}");
                return;
            }
            self.joined.remove(&key);
        }
        if let Some(ip) = next {
            match mdns.join(index, ip) {
                Ok(()) => {
                    self.joined.insert(key, ip);
                }
                Err(e) => tracing::warn!(%index, %ip, "cannot join mDNS: {e}"),
            }
        }
    }
}

fn apply(network: &Mutex<Network>, interfaces: &HashMap<u32, Interface>) {
    // recycle invokes on_closed synchronously. Remove the record and release the lock first.
    let retired = network.lock().unwrap().update(interfaces);
    for socket in retired {
        Dock::global().recycle(socket.address(), io::ErrorKind::AddrNotAvailable.into());
    }
}

pub(crate) fn addresses(nic: &Interface) -> Vec<IpAddr> {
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
    if nic.index == 0
        || virtual_device
        || nic
            .ipv4_ips()
            .any(|a| matches!(a.octets(), [198, 18 | 19, _, _]))
        || std::env::var("DHTTP_NIC_NAMES")
            .is_ok_and(|list| !list.is_empty() && !list.split(',').any(|s| s.trim() == nic.name))
    {
        return Vec::new();
    }
    let mut ips = Vec::new();
    #[cfg(target_os = "macos")]
    let mut temporary = Vec::new();
    for record in &nic.ips {
        let ip = record.ip;
        if ip.is_multicast() || ip.is_unspecified() {
            continue;
        }
        match ip {
            IpAddr::V4(a) if a.is_broadcast() || a.is_link_local() => continue,
            IpAddr::V6(a) if a.is_unicast_link_local() || a.to_ipv4_mapped().is_some() => continue,
            #[cfg(target_os = "macos")]
            IpAddr::V6(a) if !a.is_loopback() => {
                let flags = ipv6_flags(&nic.name, a).unwrap_or_default();
                // Tentative, duplicated, detached, deprecated or optimistic.
                if flags & 0x21e != 0 {
                    continue;
                }
                if flags & 0x80 != 0 {
                    temporary.push((a, record.prefix_len));
                    continue;
                }
            }
            _ => {}
        }
        ips.push(ip);
    }
    #[cfg(target_os = "macos")]
    for (ip, len) in temporary {
        let mask = u128::MAX
            .checked_shl(128 - u32::from(len.min(128)))
            .unwrap_or_default();
        if !ips.iter().any(
            |other| matches!(other, IpAddr::V6(a) if a.to_bits() & mask == ip.to_bits() & mask),
        ) {
            ips.push(ip.into());
        }
    }
    ips
}

#[cfg(target_os = "macos")]
fn ipv6_flags(name: &str, ip: std::net::Ipv6Addr) -> io::Result<i32> {
    use socket2::{Domain, Socket, Type};
    use std::os::fd::AsRawFd;
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
    // Darwin SIOCGIFAFLAG_IN6 = _IOWR('i', 73, struct in6_ifreq).
    const FLAGS: libc::c_ulong = 0xc0006949 | (size_of::<libc::in6_ifreq>() as libc::c_ulong) << 16;
    // SAFETY: zero initializes the name terminator, scope, port and union padding.
    let mut req: libc::in6_ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = src as libc::c_char;
    }
    // SAFETY: the request contains sockaddr_in6 on input and flags on success.
    unsafe {
        let addr = &mut req.ifr_ifru.ifru_addr;
        addr.sin6_len = size_of::<libc::sockaddr_in6>() as u8;
        addr.sin6_family = libc::AF_INET6 as u8;
        addr.sin6_addr.s6_addr = ip.octets();
        if libc::ioctl(socket.as_raw_fd(), FLAGS, &mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(req.ifr_ifru.ifru_flags6)
    }
}
