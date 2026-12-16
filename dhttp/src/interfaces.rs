//! Select OS network interfaces and keep Dock bindings synchronized.

use std::{
    collections::{HashMap, HashSet},
    env, io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use futures::StreamExt;
use qdns::{EndpointAddr, Family, Resolve, SystemDNS};
use qprotocol::{Dock, UdpSocket};
use tokio::{
    sync::{Notify, mpsc, oneshot, watch},
    task::JoinHandle,
    time::Instant,
};

/// A live local binding owned by the DHTTP network.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct NetworkBinding {
    pub device: String,
    pub address: SocketAddr,
}

type Bindings = HashMap<InterfaceAddress, Arc<UdpSocket>>;
type Refresh = oneshot::Sender<io::Result<()>>;

pub(crate) struct Interfaces {
    commands: mpsc::UnboundedSender<Refresh>,
    bindings: Arc<Mutex<Bindings>>,
    bindings_tx: watch::Sender<Arc<[NetworkBinding]>>,
    tasks: Mutex<Option<[JoinHandle<()>; 2]>>,
}

// Dock calls the socket factory synchronously without an ifindex argument.
tokio::task_local! { static BIND_INDEX: u32; }

fn stopped() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "network maintenance task stopped",
    )
}

fn parse_nic_names(value: &str) -> HashSet<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

async fn subscribe(
    nic_names: Option<&HashSet<String>>,
) -> io::Result<(netwatcher::AsyncWatch, HashSet<InterfaceAddress>)> {
    let mut watcher = netwatcher::watch_interfaces_async::<netwatcher::async_adapter::Tokio>()
        .map_err(io::Error::other)?;
    let snapshot = watcher.changed().await.interfaces;
    #[cfg(target_os = "android")]
    // A shared Android watcher seeds new subscribers with its cached snapshot.
    let snapshot = {
        drop(snapshot);
        netwatcher::list_interfaces().map_err(io::Error::other)?
    };
    Ok((watcher, interfaces(&snapshot, nic_names)))
}

impl Interfaces {
    pub(crate) async fn init() -> io::Result<Self> {
        let nic_names = match env::var("DHTTP_NIC_NAMES") {
            Ok(value) => Some(parse_nic_names(&value)),
            Err(env::VarError::NotPresent) => None,
            Err(env::VarError::NotUnicode(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "DHTTP_NIC_NAMES must be valid Unicode",
                ));
            }
        };
        let (mut watcher, mut desired) = subscribe(nic_names.as_ref()).await?;
        qtransport::router::QuicRouter::global();
        let dock = Dock::global();
        dock.with_socket_factory(Arc::new(|addr| {
            UdpSocket::bind(addr, BIND_INDEX.try_with(|index| *index).unwrap_or(0))
        }));

        let closed = Arc::new(Notify::new());
        dock.on_socket_closed({
            let closed = closed.clone();
            Arc::new(move |_, _| closed.notify_one())
        });

        let (refresh_dns, refresh) = watch::channel(());
        let discover = tokio::spawn(discover_stun(dock, &SystemDNS, refresh));

        let (commands, mut requests) = mpsc::unbounded_channel::<Refresh>();
        let bindings = Arc::new(Mutex::new(HashMap::new()));
        let bindings_tx = watch::Sender::new(Arc::from([]));
        let mut retry_at = reconcile(dock, &bindings, &desired, &bindings_tx)
            .then(|| Instant::now() + Duration::from_secs(1));

        let maintained_bindings = bindings.clone();
        let maintained_tx = bindings_tx.clone();

        let maintain = tokio::spawn(async move {
            loop {
                let reply = tokio::select! {
                    update = watcher.changed() => {
                        desired = interfaces(&update.interfaces, nic_names.as_ref());
                        let _ = refresh_dns.send(());
                        None
                    }
                    command = requests.recv() => {
                        let Some(reply) = command else { break };
                        match subscribe(nic_names.as_ref()).await {
                            Ok(current) => (watcher, desired) = current,
                            Err(error) => {
                                let _ = reply.send(Err(error));
                                continue;
                            }
                        }
                        let _ = refresh_dns.send(());
                        Some(reply)
                    }
                    _ = closed.notified() => None,
                    _ = async { tokio::time::sleep_until(retry_at.unwrap()).await }, if retry_at.is_some() => None,
                };

                retry_at = reconcile(dock, &maintained_bindings, &desired, &maintained_tx)
                    .then(|| Instant::now() + Duration::from_secs(1));
                if let Some(reply) = reply {
                    let _ = reply.send(Ok(()));
                }
            }
        });
        Ok(Self {
            commands,
            bindings,
            bindings_tx,
            tasks: Mutex::new(Some([discover, maintain])),
        })
    }

    pub(crate) async fn shutdown(&self) {
        let tasks = self
            .tasks
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        if let Some(tasks) = tasks {
            for task in &tasks {
                task.abort();
            }
            for task in tasks {
                let _ = task.await;
            }
        }
        reconcile(
            Dock::global(),
            &self.bindings,
            &HashSet::new(),
            &self.bindings_tx,
        );
    }

    pub(crate) async fn refresh(&self) -> crate::Result<()> {
        let (finished, result) = oneshot::channel();
        self.commands.send(finished).map_err(|_| stopped())?;
        Ok(result.await.map_err(|_| stopped())??)
    }

    pub(crate) fn active_bindings(&self) -> crate::Result<Vec<NetworkBinding>> {
        if self.commands.is_closed() {
            return Err(stopped().into());
        }
        Ok(self.bindings_tx.borrow().to_vec())
    }

    pub(crate) fn watch_bindings(&self) -> crate::Result<watch::Receiver<Arc<[NetworkBinding]>>> {
        if self.commands.is_closed() {
            return Err(stopped().into());
        }
        Ok(self.bindings_tx.subscribe())
    }
}

async fn discover_stun(dock: &Arc<Dock>, resolver: &dyn Resolve, refresh: watch::Receiver<()>) {
    tokio::join!(
        discover_stun_family(dock, resolver, Family::V4, refresh.clone()),
        discover_stun_family(dock, resolver, Family::V6, refresh),
    );
}

async fn discover_stun_family(
    dock: &Arc<Dock>,
    resolver: &dyn Resolve,
    family: Family,
    mut refresh: watch::Receiver<()>,
) {
    let stun = dock.topology().stun();
    let has_nodes = || match family {
        Family::V4 => !stun.stun_servers4().is_empty(),
        Family::V6 => !stun.stun_servers6().is_empty(),
    };
    if has_nodes() && refresh.changed().await.is_err() {
        return;
    }
    loop {
        let lookup = async {
            let mut records = resolver
                .lookup("nat.genmeta.net", "20002", Some(family))
                .await?;
            let mut addrs = Vec::new();
            while let Some((_, endpoint)) = records.next().await {
                if let EndpointAddr::Direct { addr } = endpoint {
                    addrs.push(addr);
                }
            }
            Ok::<_, io::Error>(addrs)
        };
        if let Ok(Ok(addrs)) = tokio::time::timeout(Duration::from_secs(10), lookup).await {
            match family {
                Family::V4 => {
                    let nodes: Vec<_> = addrs
                        .into_iter()
                        .filter_map(|addr| match addr {
                            SocketAddr::V4(addr) => Some(addr),
                            SocketAddr::V6(_) => None,
                        })
                        .collect();
                    if !nodes.is_empty() {
                        dock.bootstrap4(nodes);
                    }
                }
                Family::V6 => {
                    let nodes: Vec<_> = addrs
                        .into_iter()
                        .filter_map(|addr| match addr {
                            SocketAddr::V6(addr) => Some(addr),
                            SocketAddr::V4(_) => None,
                        })
                        .collect();
                    if !nodes.is_empty() {
                        dock.bootstrap6(nodes);
                    }
                }
            }
        }
        let retry = !has_nodes();
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(20)), if retry => {}
            changed = refresh.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

/// Reconcile live Dock sockets against `desired`. Returns `true` if any bind failed.
fn reconcile(
    dock: &Arc<Dock>,
    bindings: &Mutex<Bindings>,
    desired: &HashSet<InterfaceAddress>,
    bindings_tx: &watch::Sender<Arc<[NetworkBinding]>>,
) -> bool {
    let removed: Vec<_> = bindings
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .extract_if(|nic, socket| {
            !desired.contains(nic) || registered_socket(dock, socket).is_none()
        })
        .filter_map(|(_, socket)| registered_socket(dock, &socket))
        .collect();
    for socket in removed {
        dock.recycle(
            socket.address(),
            io::Error::new(io::ErrorKind::AddrNotAvailable, "network interface removed"),
        );
    }

    let mut failed = false;
    let mut bindings = bindings.lock().unwrap_or_else(|error| error.into_inner());
    for nic in desired {
        if bindings.contains_key(nic) {
            continue;
        }
        match BIND_INDEX.sync_scope(nic.index, || dock.use_socket(nic.addr)) {
            Ok(socket) => {
                bindings.insert(nic.clone(), socket);
            }
            Err(error) => {
                failed = true;
                tracing::warn!(device = %nic.name, addr = %nic.addr, %error, "interface bind failed");
            }
        }
    }
    let mut snapshot: Vec<_> = bindings
        .iter()
        .filter_map(|(nic, socket)| {
            let socket = registered_socket(dock, socket)?;
            Some(NetworkBinding {
                device: nic.name.clone(),
                address: socket.address(),
            })
        })
        .collect();
    drop(bindings);
    snapshot.sort_unstable();
    snapshot.dedup();
    bindings_tx.send_if_modified(|current| {
        if current.as_ref() == snapshot {
            return false;
        }
        *current = snapshot.into();
        true
    });
    failed
}

fn registered_socket(dock: &Dock, socket: &Arc<UdpSocket>) -> Option<Arc<UdpSocket>> {
    dock.find_socket(socket.address())
        .filter(|live| Arc::ptr_eq(live, socket))
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct InterfaceAddress {
    name: String,
    index: u32,
    addr: SocketAddr,
}

#[cfg(any(test, target_os = "macos", target_os = "ios"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ipv6State {
    Usable,
    Temporary,
    Unusable,
}

fn interfaces(
    snapshot: &HashMap<u32, netwatcher::Interface>,
    nic_names: Option<&HashSet<String>>,
) -> HashSet<InterfaceAddress> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let skipped_ipv6 = {
        use socket2::{Domain, Socket, Type};

        let flags_socket = std::cell::OnceCell::new();
        move |interface: &netwatcher::Interface| {
            skipped_ipv6_addresses(interface, |name, ip| {
                let socket = flags_socket
                    .get_or_init(|| Socket::new(Domain::IPV6, Type::DGRAM, None).ok())
                    .as_ref()?;
                ipv6_addr_state(socket, name, ip)
            })
        }
    };
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    let skipped_ipv6 = |_: &netwatcher::Interface| HashSet::new();
    select_interfaces(snapshot, nic_names, skipped_ipv6)
}

fn is_fake_ip_v4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    // RFC 2544 benchmarking range (198.18.0.0/15), widely used by fake-IP proxy TUNs (Clash/Mihomo/Sing-box).
    a == 198 && (b & 0xfe) == 18
}

fn select_interfaces(
    snapshot: &HashMap<u32, netwatcher::Interface>,
    nic_names: Option<&HashSet<String>>,
    skipped_ipv6: impl Fn(&netwatcher::Interface) -> HashSet<Ipv6Addr>,
) -> HashSet<InterfaceAddress> {
    let mut current = HashSet::new();
    for interface in snapshot.values() {
        if interface.index == 0 {
            continue;
        }
        let selected = match nic_names {
            Some(names) => names.contains(&interface.name),
            None => {
                // Skip proxy TUNs carrying fake IPv4 addresses, including their companion fake IPv6 addresses.
                !excluded_interface(&interface.name, env::consts::OS)
                    && !interface
                        .ips
                        .iter()
                        .any(|record| matches!(record.ip, IpAddr::V4(ip) if is_fake_ip_v4(ip)))
            }
        };
        if !selected {
            continue;
        }
        let skip_v6 = skipped_ipv6(interface);
        for record in &interface.ips {
            let ip = record.ip;
            let excluded = match ip {
                IpAddr::V4(ip) => {
                    let first = ip.octets()[0];
                    first == 0
                        || first >= 240
                        || ip.is_multicast()
                        || ip.is_link_local()
                        || is_fake_ip_v4(ip)
                }
                IpAddr::V6(ip) => {
                    ip.is_unspecified()
                        || ip.is_multicast()
                        || ip.is_unicast_link_local()
                        || (ip.segments()[0] & 0xffc0) == 0xfec0
                        || ip.to_ipv4_mapped().is_some()
                        || skip_v6.contains(&ip)
                }
            };
            if !excluded {
                current.insert(InterfaceAddress {
                    name: interface.name.clone(),
                    index: interface.index,
                    addr: SocketAddr::new(ip, 0),
                });
            }
        }
    }
    current
}

#[cfg(any(test, target_os = "macos", target_os = "ios"))]
fn skipped_ipv6_addresses(
    interface: &netwatcher::Interface,
    ipv6_state: impl Fn(&str, Ipv6Addr) -> Option<Ipv6State>,
) -> HashSet<Ipv6Addr> {
    let mut stable_prefixes = HashSet::new();
    let mut temporary = Vec::new();
    let mut skipped = HashSet::new();
    for record in &interface.ips {
        let IpAddr::V6(ip) = record.ip else { continue };
        if ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_unicast_link_local()
        {
            continue;
        }
        let state = ipv6_state(&interface.name, ip);
        if state == Some(Ipv6State::Unusable) {
            skipped.insert(ip);
            continue;
        }
        let length = record.prefix_len;
        if !(1..128).contains(&length) {
            continue;
        }
        let prefix = (ip.to_bits() >> (128 - length), length);
        match state {
            Some(Ipv6State::Temporary) => temporary.push((prefix, ip)),
            Some(Ipv6State::Usable) => {
                stable_prefixes.insert(prefix);
            }
            Some(Ipv6State::Unusable) | None => {}
        }
    }
    skipped.extend(
        temporary
            .into_iter()
            .filter_map(|(prefix, ip)| stable_prefixes.contains(&prefix).then_some(ip)),
    );
    skipped
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn ipv6_addr_state(socket: &socket2::Socket, name: &str, ip: Ipv6Addr) -> Option<Ipv6State> {
    use std::{mem, os::fd::AsRawFd};

    // SAFETY: Zero-initializes the ABI request including the C interface name terminator.
    let mut request: libc::in6_ifreq = unsafe { mem::zeroed() };
    if name.len() >= request.ifr_name.len() || name.as_bytes().contains(&0) {
        return None;
    }
    for (out, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *out = byte as libc::c_char;
    }
    request.ifr_ifru.ifru_addr = libc::sockaddr_in6 {
        sin6_len: mem::size_of::<libc::sockaddr_in6>() as u8,
        sin6_family: libc::AF_INET6 as libc::sa_family_t,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: ip.octets(),
        },
        sin6_scope_id: 0,
    };
    // SAFETY: `request` holds a valid interface name and IPv6 address for SIOCGIFAFLAG_IN6.
    if unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFAFLAG_IN6, &mut request) } != 0 {
        return None;
    }
    // SAFETY: On success ioctl populates `ifru_flags`.
    let flags = unsafe { request.ifr_ifru.ifru_flags };
    let unusable = libc::IN6_IFF_ANYCAST
        | libc::IN6_IFF_TENTATIVE
        | libc::IN6_IFF_DUPLICATED
        | libc::IN6_IFF_DETACHED
        | libc::IN6_IFF_DEPRECATED;
    if flags & unusable != 0 {
        return Some(Ipv6State::Unusable);
    }
    if flags & libc::IN6_IFF_TEMPORARY != 0 {
        return Some(Ipv6State::Temporary);
    }
    (flags & libc::IN6_IFF_OPTIMISTIC == 0).then_some(Ipv6State::Usable)
}

fn excluded_interface(name: &str, os: &str) -> bool {
    match os {
        "macos" | "ios" => {
            [
                "bridge", "awdl", "llw", "nan", "anpi", "ap", "feth", "vmenet", "vboxnet", "gif",
                "stf", "pktap",
            ]
            .iter()
            .any(|prefix| numbered_interface(name, prefix))
                || matches!(name, "vmnet1" | "vmnet8")
        }
        "linux" | "android" => {
            [
                "docker", "podman", "cni", "flannel.", "virbr", "vboxnet", "vnet", "lxcbr",
                "lxdbr", "incusbr", "nerdctl", "cbr", "mpqemubr", "macvtap", "ipvtap", "dummy",
                "ifb", "sit", "gre", "gretap", "erspan", "ip6tnl", "ip6gre", "teql", "tunl",
                "vxlan", "vxlan.",
            ]
            .iter()
            .any(|prefix| numbered_interface(name, prefix))
                || matches!(
                    name,
                    "docker_gwbridge"
                        | "kube-ipvs0"
                        | "kube-dummy-if"
                        | "nodelocaldns"
                        | "vmnet1"
                        | "vmnet8"
                        | "cilium_host"
                        | "cilium_net"
                        | "cilium_vxlan"
                        | "weave"
                        | "datapath"
                )
                || name
                    .strip_suffix("-nic")
                    .is_some_and(|base| numbered_interface(base, "virbr"))
                || name.strip_prefix("br-").is_some_and(|suffix| {
                    suffix.len() == 12 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
                || ["veth", "cali", "lxc"]
                    .iter()
                    .any(|prefix| hex_interface(name, prefix))
        }
        "windows" => {
            let name = name.to_ascii_lowercase();
            [
                "vethernet (default switch)",
                "vethernet (dockernat)",
                "vethernet (wsl)",
                "vethernet (wsl (hyper-v firewall))",
                "vethernet (wslcore)",
                "vethernet (nat)",
                "vethernet (hns internal nic)",
                "vethernet (dockerdesktopwsl)",
                "vethernet (dockerdesktopvm)",
                "vmware network adapter vmnet1",
                "vmware network adapter vmnet8",
                "virtualbox host-only ethernet adapter",
                "virtualbox host-only network",
                "microsoft km-test loopback adapter",
                "npcap loopback adapter",
                "teredo tunneling pseudo-interface",
                "bluetooth network connection",
                "蓝牙网络连接",
            ]
            .iter()
            .any(|base| {
                name == *base
                    || name
                        .strip_prefix(base)
                        .is_some_and(|suffix| numbered_interface(suffix, " #"))
            }) || ["local area connection* ", "本地连接* "]
                .iter()
                .any(|prefix| numbered_interface(&name, prefix))
        }
        _ => false,
    }
}

fn numbered_interface(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|suffix| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn hex_interface(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|suffix| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

#[cfg(test)]
#[path = "../tests/unit/interfaces.rs"]
mod tests;
