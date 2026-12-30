use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use dquic::{
    Dock, NameServices, RootCerts, UdpSocket,
    dbasis::net::{AddrFamily, Family},
    qtls::TlsConfigError,
};
use futures::StreamExt;
use netwatcher::{AsyncWatch, Interface, UpdateDiff, async_adapter::Tokio};
use tokio::{sync::OnceCell, task::JoinSet};

use crate::{CertificateDer, DHTTP_ROOT_CA_DER, H3EndpointRegistry, Result};

#[derive(Default)]
pub(crate) struct Network {
    // Dock calls the factory synchronously while we hold the bindings lock.
    ifindices: RwLock<HashMap<IpAddr, u32>>,
    bindings: Mutex<Bindings>,
    tasks: Mutex<JoinSet<()>>,
}

#[derive(Default)]
struct Bindings {
    selected: HashMap<u32, Vec<IpAddr>>,
    // On failure only the task that reserved this IP may retry it.
    sockets: HashMap<IpAddr, std::result::Result<Arc<UdpSocket>, tokio::task::Id>>,
    joined: HashMap<(u32, Family), IpAddr>,
}

impl Network {
    pub(crate) async fn global(init: bool) -> Result<Option<&'static Arc<Self>>> {
        static NETWORK: OnceCell<Arc<Network>> = OnceCell::const_new();
        if !init {
            return Ok(NETWORK.get());
        }
        NETWORK
            .get_or_try_init(|| async {
                Self::install_root_certs()?;
                let services = NameServices::global()?;
                let network = Arc::new(Self::default());
                let watcher = network.launch_netio().await?;
                let mut tasks = network.tasks.lock().unwrap();
                tasks.spawn(network.clone().watch_dog(watcher));
                tasks.spawn(Self::bootstrap(services, Family::V4));
                tasks.spawn(Self::bootstrap(services, Family::V6));
                drop(tasks);
                Ok(network)
            })
            .await
            .map(Some)
    }

    fn install_root_certs() -> Result<()> {
        match RootCerts::certificates() {
            Ok(_) => Ok(()),
            Err(TlsConfigError::RootCertsNotSet) => {
                Ok(RootCerts::set([CertificateDer::from(DHTTP_ROOT_CA_DER)])?)
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn bootstrap(services: &NameServices, family: Family) {
        let replies = services.resolve("nat.genmeta.net:20002", Some(family), None);
        let Some(hosts) = std::pin::pin!(replies).next().await else {
            tracing::warn!(%family, "STUN name resolution failed");
            return;
        };
        if hosts.is_empty() {
            return;
        }
        let nodes = hosts
            .into_values()
            .flat_map(HashMap::into_values)
            .flat_map(|result| result.addresses)
            .map(|ep| ep.addr());
        let dock = Dock::global();
        match family {
            Family::V4 => dock.bootstrap4(nodes.filter_map(|addr| match addr {
                SocketAddr::V4(a) => Some(a),
                _ => None,
            })),
            Family::V6 => dock.bootstrap6(nodes.filter_map(|addr| match addr {
                SocketAddr::V6(a) => Some(a),
                _ => None,
            })),
        }
    }

    pub(crate) async fn launch_netio(self: &Arc<Self>) -> Result<AsyncWatch> {
        let mut watcher =
            netwatcher::watch_interfaces_async::<Tokio>().map_err(io::Error::other)?;
        let initial = watcher.changed().await;
        *self.ifindices.write().unwrap() = Self::indices(&initial.interfaces);

        let dock = Dock::global();
        let network = self.clone();
        dock.with_socket_factory(Arc::new(move |addr| {
            let index = network
                .ifindices
                .read()
                .unwrap()
                .get(&addr.ip())
                .copied()
                .unwrap_or(0);
            UdpSocket::bind(addr, index)
        }));
        let network = self.clone();
        dock.on_socket_closed(Arc::new(move |addr, cause| {
            network.on_closed(addr, cause);
        }));
        self.apply(&initial.interfaces, Some(&initial.diff));
        Ok(watcher)
    }

    async fn watch_dog(self: Arc<Self>, mut watcher: AsyncWatch) {
        loop {
            let update = watcher.changed().await;
            self.apply(&update.interfaces, Some(&update.diff));
        }
    }

    fn indices(interfaces: &HashMap<u32, Interface>) -> HashMap<IpAddr, u32> {
        let mut indices = HashMap::new();
        for nic in interfaces.values() {
            for record in &nic.ips {
                let index = indices.entry(record.ip).or_insert(nic.index);
                *index = (*index).min(nic.index);
            }
        }
        indices
    }

    pub(crate) fn apply(
        self: &Arc<Self>,
        interfaces: &HashMap<u32, Interface>,
        diff: Option<&UpdateDiff>,
    ) {
        let mut bindings = self.bindings.lock().unwrap();
        let mut wanted = bindings.select(interfaces, diff);
        let mut indices = Self::indices(interfaces);
        indices.extend(&wanted);
        *self.ifindices.write().unwrap() = indices;
        let retired = bindings.retire(&mut wanted);
        let mut groups: HashSet<_> = retired
            .iter()
            .map(|s| (s.ifindex(), s.address().family()))
            .collect();
        for (ip, index) in wanted {
            self.bind(&mut bindings, ip);
            groups.insert((index, ip.family()));
        }
        for (index, family) in groups {
            self.sync_mdns(&mut bindings, index, family);
        }
        // recycle invokes on_closed synchronously.
        drop(bindings);
        for socket in retired {
            Dock::global().recycle(socket.address(), io::ErrorKind::AddrNotAvailable.into());
        }
    }

    fn on_closed(self: &Arc<Self>, addr: SocketAddr, cause: io::Error) {
        let mut bindings = self.bindings.lock().unwrap();
        let Some(Ok(old)) = bindings.sockets.get(&addr.ip()) else {
            return;
        };
        if old.address() != addr || Dock::global().find_socket(addr).is_some() {
            return;
        }
        let index = old.ifindex();
        tracing::warn!(%addr, %cause, "UDP socket closed");
        self.bind(&mut bindings, addr.ip());
        self.sync_mdns(&mut bindings, index, addr.family());
    }

    fn bind(self: &Arc<Self>, bindings: &mut Bindings, ip: IpAddr) {
        if bindings.try_bind(ip).is_some() {
            return;
        }
        let network = self.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let mut bindings = network.bindings.lock().unwrap();
                if !matches!(bindings.sockets.get(&ip), Some(Err(id)) if *id == tokio::task::id()) {
                    return;
                }
                if let Some(index) = bindings.try_bind(ip) {
                    network.sync_mdns(&mut bindings, index, ip.family());
                    return;
                }
            }
        });
        bindings.sockets.insert(ip, Err(task.id()));
    }

    fn sync_mdns(self: &Arc<Self>, bindings: &mut Bindings, index: u32, family: Family) {
        if let Err(e) = bindings.sync_mdns(index, family) {
            tracing::warn!(%index, "cannot update mDNS: {e}");
            let network = self.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let mut bindings = network.bindings.lock().unwrap();
                    if bindings.selected.is_empty() || bindings.sync_mdns(index, family).is_ok() {
                        return;
                    }
                }
            });
        }
    }

    pub(crate) async fn shutdown(self: &Arc<Self>) {
        let mut tasks = std::mem::take(&mut *self.tasks.lock().unwrap());
        tasks.shutdown().await;
        H3EndpointRegistry::global().clear();
        Dock::global().on_socket_closed(Arc::new(|_, _| {}));
        self.apply(&HashMap::new(), None);
    }
}

impl Bindings {
    fn select(
        &mut self,
        interfaces: &HashMap<u32, Interface>,
        diff: Option<&UpdateDiff>,
    ) -> HashMap<IpAddr, u32> {
        self.selected
            .retain(|index, _| interfaces.contains_key(index));
        for (&index, nic) in interfaces {
            if diff.is_none_or(|d| d.added.contains_key(&index) || d.modified.contains_key(&index))
                || !self.selected.contains_key(&index)
            {
                self.selected.insert(index, addresses(nic));
            }
        }
        // A socket address can select only one interface. Prefer the lowest eligible index.
        let mut wanted = HashMap::new();
        for (&index, ips) in &self.selected {
            for &ip in ips {
                let current = wanted.entry(ip).or_insert(index);
                *current = (*current).min(index);
            }
        }
        wanted
    }

    fn retire(&mut self, wanted: &mut HashMap<IpAddr, u32>) -> Vec<Arc<UdpSocket>> {
        self.sockets
            .extract_if(|ip, socket| {
                let Some(index) = wanted.get(ip) else {
                    return true;
                };
                if socket.as_ref().is_ok_and(|s| s.ifindex() != *index) {
                    return true;
                }
                wanted.remove(ip);
                false
            })
            .filter_map(|(_, s)| s.ok())
            .collect()
    }

    fn try_bind(&mut self, ip: IpAddr) -> Option<u32> {
        let socket = Dock::global()
            .use_socket(SocketAddr::new(ip, 0))
            .inspect_err(|e| tracing::warn!(%ip, "cannot bind UDP socket: {e}"))
            .ok()?;
        let index = socket.ifindex();
        self.sockets.insert(ip, Ok(socket));
        Some(index)
    }

    fn sync_mdns(&mut self, index: u32, family: Family) -> io::Result<()> {
        let key = (index, family);
        let next = self
            .sockets
            .values()
            .flatten()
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
            return Ok(());
        }
        let mdns = NameServices::global()?.mdns();
        if let Some(ip) = old {
            mdns.leave(index, ip)?;
            self.joined.remove(&key);
        }
        if let Some(ip) = next {
            mdns.join(index, ip)?;
            self.joined.insert(key, ip);
        }
        Ok(())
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
