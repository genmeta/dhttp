use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use dquic::{
    Dock, NameServices, RootCerts, UdpSocket,
    dbasis::{
        EndpointAddr, Scope,
        net::{Family, Ipv4AddrExt, addr::Routable},
    },
    qtls::TlsConfigError,
};
use futures::StreamExt;
use netwatcher::{AsyncWatch, Interface, Update, async_adapter::Tokio};
use tokio::{sync::OnceCell, time::Instant};

use crate::{
    CertificateDer, DHTTP_ROOT_CA_DER, Result,
    ipv6::{self, Status},
};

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
            let index = network.ifindex(addr).unwrap_or(0);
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

    fn ifindex(&self, addr: SocketAddr) -> Option<u32> {
        let scope = match addr {
            SocketAddr::V6(a) => a.scope_id(),
            SocketAddr::V4(_) => 0,
        };
        self.ifindices
            .read()
            .unwrap()
            .get(&local_addr(scope, addr.ip()))
            .copied()
    }

    fn indices(interfaces: &HashMap<u32, Interface>) -> HashMap<SocketAddr, u32> {
        let mut indices = HashMap::new();
        for nic in interfaces.values() {
            for record in &nic.ips {
                let index = indices
                    .entry(local_addr(nic.index, record.ip))
                    .or_insert(nic.index);
                *index = (*index).min(nic.index);
            }
        }
        indices
    }

    pub(crate) fn apply(self: &Arc<Self>, update: &Update) {
        let mut changed: HashSet<_> = update
            .addrs_added()
            .chain(update.addrs_removed())
            .map(|(index, record)| local_addr(index, record.ip))
            .collect();
        // A rename or a change to another address can change the whole interface's filter.
        for index in update.diff.modified.keys() {
            changed.extend(
                update.interfaces[index]
                    .ips
                    .iter()
                    .map(|record| local_addr(*index, record.ip)),
            );
        }

        // The same IP may still be present on another interface. Prefer an eligible one.
        let mut choices = HashMap::new();
        let mut status = ipv6::lookup();
        for nic in update.interfaces.values() {
            if !nic
                .ips
                .iter()
                .any(|record| changed.contains(&local_addr(nic.index, record.ip)))
            {
                continue;
            }
            // Keep the factory's fallback index even for IPs we won't bind.
            let all = nic.ips.iter().map(|record| (record.ip, Status::Unusable));
            let eligible = filter_eligible(nic).map(|ip| {
                let state = match ip {
                    IpAddr::V6(addr) if !addr.is_loopback() => status(nic, addr),
                    _ => Status::Preferred { temporary: false },
                };
                (ip, state)
            });
            for (ip, state) in all.chain(eligible) {
                let rank = (state == Status::Unusable, nic.index, state);
                let best = choices.entry(local_addr(nic.index, ip)).or_insert(rank);
                *best = (*best).min(rank);
            }
        }

        let mut bindings = self.bindings.lock().unwrap();
        let mut indices = self.ifindices.write().unwrap();
        let mut groups = HashSet::new();
        for addr in changed {
            if let Some(old) = indices.remove(&addr) {
                groups.insert(NicAndIpClass::new(old, addr.ip()));
            }
            if let Some(&(_, index, _)) = choices.get(&addr) {
                indices.insert(addr, index);
                groups.insert(NicAndIpClass::new(index, addr.ip()));
            }
        }
        // An unchanged IP may belong to an interface outside this update.
        choices.retain(|ip, (_, index, _)| indices.get(ip) == Some(index));
        drop(indices);

        for key in groups {
            let current = bindings.get(&key).map(BindState::ip);
            let candidates = choices.iter().filter_map(|(addr, &(_, owner, state))| {
                (NicAndIpClass::new(owner, addr.ip()) == key).then_some((addr.ip(), state))
            });
            let next = best_address(candidates, current);
            if next == current {
                continue;
            }
            let replacement = next.and_then(|ip| self.try_bind(key, ip));
            if next.is_some()
                && replacement.is_none()
                && let Some(BindState::Living { socket, .. }) = bindings.get(&key)
                && choices
                    .get(&local_addr(socket.ifindex(), socket.address().ip()))
                    .is_some_and(|&(excluded, owner, _)| !excluded && owner == socket.ifindex())
            {
                // Keep the working socket if upgrading to a better address failed.
                continue;
            }
            if let Some(BindState::Living { socket, .. }) = bindings.remove(&key) {
                self.sync_mdns(&socket, false);
            }
            if let Some(ip) = next {
                bindings.insert(key, replacement.unwrap_or_else(|| self.revive(key, ip)));
            }
        }
    }

    fn on_closed(self: &Arc<Self>, addr: SocketAddr, cause: io::Error) {
        let mut bindings = self.bindings.lock().unwrap();
        let Some(index) = self.ifindex(addr) else {
            return;
        };
        let key = NicAndIpClass::new(index, addr.ip());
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

    fn try_bind(self: &Arc<Self>, key: NicAndIpClass, ip: IpAddr) -> Option<BindState> {
        let addr = match key {
            NicAndIpClass::Lla(index) => local_addr(index, ip),
            _ => SocketAddr::new(ip, 0),
        };
        let socket = Dock::global()
            .use_socket(addr)
            .inspect_err(|e| tracing::warn!(%ip, "cannot bind UDP socket: {e}"))
            .ok()?;
        self.sync_mdns(&socket, true);
        Some(BindState::Living {
            socket,
            created_at: Instant::now(),
        })
    }

    fn revive(self: &Arc<Self>, key: NicAndIpClass, ip: IpAddr) -> BindState {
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
                if let Some(live) = network.try_bind(key, ip) {
                    bindings.insert(key, live);
                    return;
                }
            }
        });
        BindState::Reviving { ip, died_at }
    }

    fn sync_mdns(self: &Arc<Self>, socket: &UdpSocket, join: bool) {
        let ip = socket.address().ip();
        let index = socket.ifindex();
        let key = NicAndIpClass::new(index, ip);
        if EndpointAddr::direct(socket.address()).scope() != Some(Scope::Internal) {
            return;
        }
        let update = move || {
            let mdns = NameServices::global()?.mdns();
            if join {
                mdns.join(index, ip)
            } else {
                mdns.leave(index, ip)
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
