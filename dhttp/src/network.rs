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
    bindings: Mutex<HashMap<NicFamily, BindState>>,
}

type NicFamily = (u32, Family);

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
            // Keep the factory's fallback index even for IPs we won't bind.
            let all = nic.ips.iter().map(|record| (record.ip, true));
            let eligible = filter_eligible(nic).map(|ip| (ip, false));
            for (ip, excluded) in all.chain(eligible) {
                let rank = (excluded, nic.index);
                let best = choices.entry(ip).or_insert(rank);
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
            if let Some(state) = bindings.get(&key)
                && choices.get(&state.ip()) == Some(&(false, index))
            {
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
            if let Some(BindState::Living { socket, .. }) = bindings.remove(&key) {
                self.sync_mdns(&socket, false);
            }
            if let Some(ip) = next {
                let state = self.try_bind(ip).unwrap_or_else(|| self.revive(key, ip));
                bindings.insert(key, state);
            }
        }
    }

    fn on_closed(self: &Arc<Self>, addr: SocketAddr, cause: io::Error) {
        let mut bindings = self.bindings.lock().unwrap();
        let Some(&index) = self.ifindices.read().unwrap().get(&addr.ip()) else {
            return;
        };
        let key = (index, addr.family());
        let Some(BindState::Living { socket, created_at }) = bindings.get(&key) else {
            return;
        };
        if socket.address() != addr {
            return;
        }
        tracing::warn!(%addr, %cause, uptime = ?created_at.elapsed(), "UDP socket closed");
        self.sync_mdns(socket, false);
        bindings.insert(key, self.revive(key, addr.ip()));
    }

    fn try_bind(self: &Arc<Self>, ip: IpAddr) -> Option<BindState> {
        let socket = Dock::global()
            .use_socket(SocketAddr::new(ip, 0))
            .inspect_err(|e| tracing::warn!(%ip, "cannot bind UDP socket: {e}"))
            .ok()?;
        self.sync_mdns(&socket, true);
        Some(BindState::Living {
            socket,
            created_at: Instant::now(),
        })
    }

    fn revive(self: &Arc<Self>, key: NicFamily, ip: IpAddr) -> BindState {
        let died_at = Instant::now();
        let network = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(3)).await;
                let mut bindings = network.bindings.lock().unwrap();
                // A removed and re-added IP starts a new recovery.
                if !matches!(
                    bindings.get(&key),
                    Some(BindState::Reviving { ip: target, died_at: since })
                        if *target == ip && *since == died_at
                ) {
                    return;
                }
                if let Some(live) = network.try_bind(ip) {
                    bindings.insert(key, live);
                    return;
                }
            }
        });
        BindState::Reviving { ip, died_at }
    }

    fn sync_mdns(self: &Arc<Self>, socket: &UdpSocket, join: bool) {
        let ip = socket.address().ip();
        let key = (socket.ifindex(), ip.family());
        let update = move || {
            let mdns = NameServices::global()?.mdns();
            if join {
                mdns.join(key.0, ip)
            } else {
                mdns.leave(key.0, ip)
            }
        };
        if let Err(e) = update() {
            tracing::warn!(?key, %ip, "cannot update mDNS: {e}");
            let network = self.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let bindings = network.bindings.lock().unwrap();
                    let live = matches!(
                        bindings.get(&key),
                        Some(BindState::Living { socket, .. }) if socket.address().ip() == ip
                    );
                    if live != join || update().is_ok() {
                        return;
                    }
                }
            });
        }
    }
}

pub(crate) fn filter_eligible(nic: &Interface) -> impl Iterator<Item = IpAddr> {
    let records = if skip_interface(nic) {
        &[]
    } else {
        nic.ips.as_slice()
    };
    let eligible = records.iter().filter(|record| {
        let ip = record.ip;
        !ip.is_multicast()
            && !ip.is_unspecified()
            && match ip {
                IpAddr::V4(a) => !a.is_broadcast() && !a.is_link_local(),
                IpAddr::V6(a) => !a.is_unicast_link_local() && a.to_ipv4_mapped().is_none(),
            }
    });

    #[cfg(not(target_os = "macos"))]
    return eligible.map(|record| record.ip);
    #[cfg(target_os = "macos")]
    prefer_stable_ipv6(eligible, |ip| ipv6_flags(&nic.name, ip).unwrap_or_default())
}

fn skip_interface(nic: &Interface) -> bool {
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

#[cfg(target_os = "macos")]
pub(crate) fn prefer_stable_ipv6<'a>(
    mut records: impl Iterator<Item = &'a netwatcher::IpRecord>,
    flags: impl Fn(std::net::Ipv6Addr) -> i32,
) -> impl Iterator<Item = IpAddr> {
    use std::collections::VecDeque;

    // Tentative, duplicated, detached, deprecated or optimistic.
    const UNUSABLE: i32 = 0x21e;
    const TEMPORARY: i32 = 0x80;

    let mut prefixes = Vec::new();
    let mut temporary = VecDeque::new();
    std::iter::from_fn(move || {
        for record in records.by_ref() {
            let IpAddr::V6(ip) = record.ip else {
                return Some(record.ip);
            };
            let flags = if ip.is_loopback() { 0 } else { flags(ip) };
            if flags & UNUSABLE != 0 {
                continue;
            }
            if flags & TEMPORARY != 0 {
                temporary.push_back((ip, record.prefix_len));
                continue;
            }
            prefixes.push(ip.to_bits());
            return Some(record.ip);
        }

        // A stable address may come later. Fall back to one temporary IP per prefix.
        while let Some((ip, len)) = temporary.pop_front() {
            let bits = ip.to_bits();
            let len = u32::from(len.min(128));
            if !prefixes
                .iter()
                .any(|other| (bits ^ other).leading_zeros() >= len)
            {
                prefixes.push(bits);
                return Some(ip.into());
            }
        }
        None
    })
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
