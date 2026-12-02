//! Select OS network interfaces. Dock owns UDP reception, routes and NAT maintenance.
use super::NetworkBinding;
use qprotocol::{Dock, UdpSocket};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::sync::{Notify, mpsc, oneshot, watch};

pub(super) struct Interfaces {
    commands: mpsc::UnboundedSender<Refresh>,
    active: watch::Receiver<Vec<(NetworkBinding, Weak<UdpSocket>)>>,
}

type Refresh = oneshot::Sender<io::Result<()>>;

// Dock calls its process-wide factory synchronously. Scope the selected interface to
// this one call; unrelated callers (including ephemeral sockets) use OS routing.
tokio::task_local! { static BIND_INDEX: u32; }

fn stopped() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "network maintenance task stopped",
    )
}

async fn subscribe() -> io::Result<netwatcher::AsyncWatch> {
    let mut watcher = netwatcher::watch_interfaces_async::<netwatcher::async_adapter::Tokio>()
        .map_err(io::Error::other)?;
    watcher.changed().await;
    Ok(watcher)
}

impl Interfaces {
    pub(super) async fn init() -> io::Result<Self> {
        let mut watcher = subscribe().await?;
        qtransport::router::QuicRouter::global();
        let dock = Dock::global().clone();
        dock.with_socket_factory(Arc::new(|addr| {
            UdpSocket::bind(addr, BIND_INDEX.try_with(|index| *index).unwrap_or(0))
        }));
        let mut bindings = Vec::new();
        let (published, active) = watch::channel(Vec::new());
        let (commands, mut requests) = mpsc::unbounded_channel::<Refresh>();
        let closed = Arc::new(Notify::new());
        dock.on_socket_closed(Arc::new({
            let closed = closed.clone();
            move |_| closed.notify_one()
        }));
        let mut needs_retry = scan(&dock, &mut bindings, &published)?;
        tokio::spawn(async move {
            let refresh_dns = Notify::new();
            let nodes_added = Notify::new();
            let watch_interfaces = async {
                let mut retry = tokio::time::interval(Duration::from_secs(1));
                retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    let mut pending = Vec::new();
                    tokio::select! {
                        command = requests.recv() => {
                            let Some(command) = command else { return };
                            pending.push(command);
                            while let Ok(next) = requests.try_recv() { pending.push(next); }
                        }
                        _ = watcher.changed() => { refresh_dns.notify_one(); }
                        _ = closed.notified() => { needs_retry = true; continue; }
                        _ = nodes_added.notified() => {}
                        _ = retry.tick(), if needs_retry => {}
                    }
                    let result = async {
                        if !pending.is_empty() {
                            watcher = subscribe().await?;
                            refresh_dns.notify_one();
                        }
                        scan(&dock, &mut bindings, &published)
                    }
                    .await;
                    needs_retry = result.as_ref().copied().unwrap_or(true);
                    if let Err(e) = &result {
                        tracing::warn!(%e, "network scan failed");
                    }
                    for cmd in pending {
                        let _ = cmd.send(
                            result
                                .as_ref()
                                .map(|_| ())
                                .map_err(|e| io::Error::new(e.kind(), e.to_string())),
                        );
                    }
                }
            };
            tokio::pin!(watch_interfaces);
            tokio::select! {
                _ = &mut watch_interfaces => {}
                _ = discover_stun(&dock, &refresh_dns, &nodes_added) => watch_interfaces.await,
            }
        });
        Ok(Self { commands, active })
    }

    pub(super) async fn refresh(&self) -> crate::Result<()> {
        let (finished, result) = oneshot::channel();
        self.commands.send(finished).map_err(|_| stopped())?;
        Ok(result.await.map_err(|_| stopped())??)
    }

    pub(super) fn active_bindings(&self) -> crate::Result<Vec<NetworkBinding>> {
        if self.commands.is_closed() {
            return Err(stopped().into());
        }
        Ok(self
            .active
            .borrow()
            .iter()
            .filter(|(binding, socket)| {
                Dock::global()
                    .find_socket(binding.address)
                    .is_some_and(|live| Weak::ptr_eq(&Arc::downgrade(&live), socket))
            })
            .map(|(binding, _)| binding.clone())
            .collect())
    }
}

async fn discover_stun(dock: &Dock, refresh: &Notify, added: &Notify) {
    let stun = dock.topology().stun();
    while stun.stun_servers4().is_empty() || stun.stun_servers6().is_empty() {
        let lookup = tokio::net::lookup_host(("nat.genmeta.net", 20002));
        if let Ok(Ok(nodes)) = tokio::time::timeout(Duration::from_secs(10), lookup).await {
            let mut v4 = Vec::new();
            let mut v6 = Vec::new();
            for node in nodes {
                match node {
                    SocketAddr::V4(addr) => v4.push(addr),
                    SocketAddr::V6(addr) => v6.push(addr),
                }
            }
            if !v4.is_empty() && stun.stun_servers4().is_empty() {
                dock.bootstrap4(v4);
                added.notify_one();
            }
            if !v6.is_empty() && stun.stun_servers6().is_empty() {
                dock.bootstrap6(v6);
                added.notify_one();
            }
        }
        tokio::select! { _ = tokio::time::sleep(Duration::from_secs(20)) => {}, _ = refresh.notified() => {} }
    }
}

struct Binding {
    nic: InterfaceAddress,
    bound: SocketAddr,
    socket: Weak<UdpSocket>,
    had_agent: bool,
}

fn scan(
    dock: &Arc<Dock>,
    bindings: &mut Vec<Binding>,
    published: &watch::Sender<Vec<(NetworkBinding, Weak<UdpSocket>)>>,
) -> io::Result<bool> {
    let desired = interfaces(&netwatcher::list_interfaces().map_err(io::Error::other)?);
    reconcile(dock, bindings, published, &desired)
}

fn reconcile(
    dock: &Arc<Dock>,
    bindings: &mut Vec<Binding>,
    published: &watch::Sender<Vec<(NetworkBinding, Weak<UdpSocket>)>>,
    desired: &HashSet<InterfaceAddress>,
) -> io::Result<bool> {
    // Keep track of Dock-owned receivers even while their interface is absent. A
    // returning interface may reuse its live socket instead of leaking another one.
    bindings.retain(|b| {
        dock.find_socket(b.bound)
            .is_some_and(|s| Weak::ptr_eq(&b.socket, &Arc::downgrade(&s)))
    });
    let stun = dock.topology().stun();
    let mut needs_retry = false;
    for nic in desired {
        let needs_agent = match nic.addr.ip() {
            IpAddr::V4(ip) => {
                !ip.is_loopback() && !ip.is_link_local() && !stun.stun_servers4().is_empty()
            }
            IpAddr::V6(ip) => {
                !ip.is_loopback() && !ip.is_unicast_link_local() && !stun.stun_servers6().is_empty()
            }
        };
        // Dock snapshots its agent at creation. When DNS arrives late, open one
        // agent-enabled binding and keep the original LAN socket for active streams.
        if bindings
            .iter()
            .any(|b| b.nic == *nic && (!needs_agent || b.had_agent))
        {
            continue;
        }
        match BIND_INDEX.sync_scope(nic.index, || dock.use_socket(nic.addr)) {
            Ok(socket) => bindings.push(Binding {
                nic: nic.clone(),
                bound: socket.local_addr()?,
                socket: Arc::downgrade(&socket),
                had_agent: needs_agent,
            }),
            Err(error) => {
                needs_retry = true;
                tracing::warn!(device = %nic.name, addr = %nic.addr, %error, "interface bind failed");
            }
        }
    }
    published.send_replace(
        bindings
            .iter()
            .filter(|b| desired.contains(&b.nic))
            .map(|b| {
                (
                    NetworkBinding {
                        device: b.nic.name.clone(),
                        address: b.bound,
                    },
                    b.socket.clone(),
                )
            })
            .collect(),
    );
    Ok(needs_retry)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct InterfaceAddress {
    name: String,
    index: u32,
    hw_addr: String,
    addr: SocketAddr,
}

fn interfaces(snapshot: &HashMap<u32, netwatcher::Interface>) -> HashSet<InterfaceAddress> {
    let mut current = HashSet::new();
    for interface in snapshot.values() {
        if excluded_interface(&interface.name, std::env::consts::OS) {
            continue;
        }
        // Keep other candidates, including VPNs and empty Windows friendly names.
        // Successful binding alone does not establish peer reachability.
        if interface.index == 0 {
            continue;
        }
        for record in &interface.ips {
            let ip = record.ip;
            if ip.is_unspecified()
                || ip.is_multicast()
                || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
            {
                continue;
            }
            let addr = match ip {
                IpAddr::V4(ip) => SocketAddr::new(ip.into(), 0),
                IpAddr::V6(ip) => SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    0,
                    0,
                    if ip.is_unicast_link_local() {
                        interface.index
                    } else {
                        0
                    },
                )),
            };
            current.insert(InterfaceAddress {
                name: interface.name.clone(),
                index: interface.index,
                hw_addr: interface.hw_addr.clone(),
                addr,
            });
        }
    }
    current
}

/// Exclude known auxiliary interfaces before binding or publishing addresses.
/// Names are a platform-specific policy, not a reachability check. Keep unknown
/// names, VPNs and generic Linux bridges, which may be the host's main network.
fn excluded_interface(name: &str, os: &str) -> bool {
    match os {
        "macos" | "ios" => {
            ["bridge", "awdl", "llw", "vboxnet"]
                .iter()
                .any(|prefix| numbered_interface(name, prefix))
                || matches!(name, "vmnet1" | "vmnet8")
        }
        "linux" | "android" => {
            [
                "docker", "podman", "cni", "flannel.", "virbr", "vboxnet", "dummy", "ifb",
            ]
            .iter()
            .any(|prefix| numbered_interface(name, prefix))
                || matches!(name, "docker_gwbridge" | "kube-ipvs0" | "vmnet1" | "vmnet8")
                || name
                    .strip_suffix("-nic")
                    .is_some_and(|base| numbered_interface(base, "virbr"))
                || name.strip_prefix("br-").is_some_and(|suffix| {
                    suffix.len() == 12 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
                || name.strip_prefix("veth").is_some_and(|suffix| {
                    !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
        }
        "windows" => {
            let name = name.to_ascii_lowercase();
            matches!(
                name.as_str(),
                "vethernet (default switch)"
                    | "vethernet (dockernat)"
                    | "vethernet (wsl)"
                    | "vethernet (wsl (hyper-v firewall))"
                    | "vmware network adapter vmnet1"
                    | "vmware network adapter vmnet8"
            ) || [
                "virtualbox host-only ethernet adapter",
                "virtualbox host-only network",
            ]
            .iter()
            .any(|base| {
                name == *base
                    || name
                        .strip_prefix(base)
                        .is_some_and(|suffix| numbered_interface(suffix, " #"))
            })
        }
        _ => false,
    }
}

fn numbered_interface(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|suffix| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
    })
}

#[cfg(test)]
#[path = "../../tests/unit/network/interfaces.rs"]
mod tests;
