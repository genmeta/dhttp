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
use netwatcher::{AsyncWatch, Interface, Update, async_adapter::Tokio};
use tokio::{sync::OnceCell, time::Instant};

use crate::{CertificateDer, DHTTP_ROOT_CA_DER, Result};

#[derive(Default)]
pub(crate) struct Network {
    // Dock calls the factory synchronously while we hold the bindings lock.
    ifindices: RwLock<HashMap<IpAddr, u32>>,
    bindings: Mutex<Bindings>,
}

type Group = (u32, Family);

#[derive(Default)]
struct Bindings {
    // Dock holds weak references. Keep each socket alive until its own close callback.
    sockets: HashMap<SocketAddr, Arc<UdpSocket>>,
    current: HashMap<Group, SocketAddr>,
    pending: HashMap<Group, (IpAddr, Instant)>,
    joined: HashMap<Group, IpAddr>,
}

impl Network {
    pub(crate) async fn global() -> Result<&'static Arc<Self>> {
        static NETWORK: OnceCell<Arc<Network>> = OnceCell::const_new();
        NETWORK
            .get_or_try_init(|| async {
                Self::install_root_certs()?;
                let services = NameServices::global()?;
                tokio::spawn(Self::join_internet(services, Family::V4));
                tokio::spawn(Self::join_internet(services, Family::V6));

                let network = Arc::new(Self::default());
                let watcher = network.launch_netio().await?;
                tokio::spawn(network.clone().watch_dog(watcher));
                Ok(network)
            })
            .await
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

    async fn join_internet(services: &NameServices, family: Family) {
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
        self.apply(&initial);
        Ok(watcher)
    }

    async fn watch_dog(self: Arc<Self>, mut watcher: AsyncWatch) {
        loop {
            self.apply(&watcher.changed().await);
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

    pub(crate) fn apply(self: &Arc<Self>, update: &Update) {
        let mut changed: HashSet<_> = update
            .addrs_added()
            .chain(update.addrs_removed())
            .map(|(_, record)| record.ip)
            .collect();
        // A rename or a change to another address can change the whole interface's filter.
        for index in update.diff.modified.keys() {
            changed.extend(update.interfaces[index].ips.iter().map(|record| record.ip));
        }

        // The same IP may still be present on another interface. Prefer an eligible one.
        let mut choices = HashMap::new();
        for nic in update.interfaces.values() {
            if !nic.ips.iter().any(|record| changed.contains(&record.ip)) {
                continue;
            }
            let eligible = addresses(nic);
            for record in &nic.ips {
                let rank = (!eligible.contains(&record.ip), nic.index);
                let best = choices.entry(record.ip).or_insert(rank);
                *best = (*best).min(rank);
            }
        }

        let mut bindings = self.bindings.lock().unwrap();
        let mut indices = self.ifindices.write().unwrap();
        let mut groups = HashSet::new();
        for ip in changed {
            if let Some(old) = indices.remove(&ip) {
                groups.insert((old, ip.family()));
            }
            if let Some(&(_, index)) = choices.get(&ip) {
                indices.insert(ip, index);
                groups.insert((index, ip.family()));
            }
        }
        // An unchanged IP may belong to an interface outside this update.
        choices.retain(|ip, (_, index)| indices.get(ip) == Some(index));
        drop(indices);

        for key @ (index, family) in groups {
            let existing = bindings
                .current
                .get(&key)
                .map(SocketAddr::ip)
                .or_else(|| bindings.pending.get(&key).map(|&(ip, _)| ip));
            if existing.is_some_and(|ip| choices.get(&ip) == Some(&(false, index))) {
                continue;
            }
            let next = choices
                .iter()
                .filter(|(ip, choice)| **choice == (false, index) && ip.family() == family)
                .map(|(&ip, _)| ip)
                .min_by_key(|&ip| {
                    let private = match ip {
                        IpAddr::V4(a) => a.is_private(),
                        IpAddr::V6(a) => a.is_unique_local(),
                    };
                    (!private, ip)
                });
            // Old sockets stay alive until Dock reports their closure.
            bindings.current.remove(&key);
            bindings.pending.remove(&key);
            if let Some(ip) = next
                && !bindings.try_bind(ip)
            {
                self.recover(&mut bindings, key, ip);
            }
            self.sync_mdns(&mut bindings, key);
        }
    }

    fn on_closed(self: &Arc<Self>, addr: SocketAddr, cause: io::Error) {
        let mut bindings = self.bindings.lock().unwrap();
        let Some(socket) = bindings.sockets.remove(&addr) else {
            return;
        };
        let key = (socket.ifindex(), addr.family());
        if bindings.current.get(&key) != Some(&addr) {
            return;
        }
        bindings.current.remove(&key);
        tracing::warn!(%addr, %cause, "UDP socket closed");
        self.recover(&mut bindings, key, addr.ip());
        self.sync_mdns(&mut bindings, key);
    }

    fn recover(self: &Arc<Self>, bindings: &mut Bindings, key: Group, ip: IpAddr) {
        let delay = Duration::from_secs(3);
        let mut next = Instant::now() + delay;
        bindings.pending.insert(key, (ip, next));
        let network = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep_until(next).await;
                let mut bindings = network.bindings.lock().unwrap();
                // A removed and re-added IP has its own recovery deadline.
                if bindings.pending.get(&key) != Some(&(ip, next)) {
                    return;
                }
                if bindings.try_bind(ip) {
                    bindings.pending.remove(&key);
                    network.sync_mdns(&mut bindings, key);
                    return;
                }
                next = Instant::now() + delay;
                bindings.pending.insert(key, (ip, next));
            }
        });
    }

    fn sync_mdns(self: &Arc<Self>, bindings: &mut Bindings, key: Group) {
        if let Err(e) = bindings.sync_mdns(key) {
            tracing::warn!(?key, "cannot update mDNS: {e}");
            let network = self.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let mut bindings = network.bindings.lock().unwrap();
                    if bindings.sync_mdns(key).is_ok() {
                        return;
                    }
                }
            });
        }
    }
}

impl Bindings {
    fn try_bind(&mut self, ip: IpAddr) -> bool {
        let socket = match Dock::global().use_socket(SocketAddr::new(ip, 0)) {
            Ok(socket) => socket,
            Err(e) => {
                tracing::warn!(%ip, "cannot bind UDP socket: {e}");
                return false;
            }
        };
        self.current
            .insert((socket.ifindex(), ip.family()), socket.address());
        self.sockets.insert(socket.address(), socket);
        true
    }

    fn sync_mdns(&mut self, key: Group) -> io::Result<()> {
        let (index, _) = key;
        let next = self.current.get(&key).map(SocketAddr::ip);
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
