//! Select OS network interfaces. Dock owns UDP reception, routes and NAT maintenance.
use super::{NetworkBinding, connection::Connections};
use qprotocol::{Dock, SocketBinding, UdpSocket};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::sync::{Notify, mpsc, oneshot, watch};

pub(super) struct Interfaces {
    commands: mpsc::UnboundedSender<Refresh>,
    active: watch::Receiver<Vec<(NetworkBinding, Weak<UdpSocket>)>>,
}

struct Refresh {
    restart: bool,
    finished: oneshot::Sender<io::Result<()>>,
}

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
    pub(super) async fn init(pool: Arc<Mutex<Option<Connections>>>) -> io::Result<Self> {
        let mut watcher = subscribe().await?;
        qtransport::router::QuicRouter::global();
        let dock = Dock::global().clone();
        let mut bindings = HashMap::new();
        let (published, active) = watch::channel(Vec::new());
        let (commands, mut requests) = mpsc::unbounded_channel::<Refresh>();
        let failed = Arc::new(Notify::new());
        dock.on_socket_error(Arc::new({
            let failed = failed.clone();
            move |_, _| failed.notify_one()
        }));
        let mut needs_retry = scan(&dock, &mut bindings, &published).await?;
        tokio::spawn(async move {
            let refresh_dns = Notify::new();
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
                        _ = failed.notified() => {}
                        _ = retry.tick(), if needs_retry => {}
                    }
                    let restart = pending.iter().any(|cmd| cmd.restart);
                    if restart {
                        let retired = pool.lock().unwrap().take();
                        drop(retired);
                        published.send_replace(vec![]);
                        futures::future::join_all(
                            bindings.drain().map(|(_, binding)| binding.close()),
                        )
                        .await;
                    }
                    let result = async {
                        if !pending.is_empty() {
                            watcher = subscribe().await?;
                            refresh_dns.notify_one();
                        }
                        scan(&dock, &mut bindings, &published).await
                    }
                    .await;
                    needs_retry = result.as_ref().copied().unwrap_or(true);
                    if result.is_ok() {
                        pool.lock().unwrap().get_or_insert_with(Connections::new);
                    }
                    if let Err(e) = &result {
                        tracing::warn!(%e, "network scan failed");
                    }
                    for cmd in pending {
                        let _ = cmd.finished.send(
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
                _ = discover_stun(&dock, &refresh_dns) => watch_interfaces.await,
            }
        });
        Ok(Self { commands, active })
    }

    pub(super) async fn refresh(&self, restart: bool) -> crate::Result<()> {
        let (finished, result) = oneshot::channel();
        self.commands
            .send(Refresh { restart, finished })
            .map_err(|_| stopped())?;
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

async fn discover_stun(dock: &Dock, refresh: &Notify) {
    // Applications can provision bootstrap nodes before initializing DHTTP.
    let mut previous = dock.topology().stun().stun_servers();
    if !previous.is_empty() {
        return;
    }
    loop {
        let lookup = tokio::net::lookup_host(("nat.genmeta.net", 20002));
        let mut delay = Duration::from_secs(20);
        if let Ok(Ok(nodes)) = tokio::time::timeout(Duration::from_secs(10), lookup).await {
            let nodes: Vec<_> = nodes.collect();
            if !nodes.is_empty() {
                if dock.topology().stun().stun_servers() != previous {
                    return;
                }
                dock.bootstrap(nodes);
                previous = dock.topology().stun().stun_servers();
                delay = Duration::from_secs(300);
            }
        }
        tokio::select! { _ = tokio::time::sleep(delay) => {}, _ = refresh.notified() => {} }
    }
}

async fn scan(
    dock: &Arc<Dock>,
    bindings: &mut HashMap<InterfaceAddress, SocketBinding>,
    published: &watch::Sender<Vec<(NetworkBinding, Weak<UdpSocket>)>>,
) -> io::Result<bool> {
    let desired = interfaces(&netwatcher::list_interfaces().map_err(io::Error::other)?);
    let stale: Vec<_> = bindings
        .extract_if(|nic, binding| {
            !desired.contains(nic)
                || binding.is_finished()
                || binding
                    .socket()
                    .local_addr()
                    .ok()
                    .and_then(|bound| dock.find_socket(bound))
                    .is_none_or(|live| !Arc::ptr_eq(&live, binding.socket()))
        })
        .map(|(_, binding)| binding)
        .collect();
    for binding in stale {
        binding.close().await;
    }
    let mut needs_retry = false;
    for nic in desired {
        if bindings.contains_key(&nic) {
            continue;
        }
        match dock.bind_interface(nic.addr, nic.index) {
            Ok(binding) => {
                bindings.insert(nic, binding);
            }
            Err(error) => {
                needs_retry = true;
                tracing::warn!(device = %nic.name, addr = %nic.addr, %error, "interface bind failed")
            }
        }
    }
    published.send_replace(
        bindings
            .iter()
            .filter_map(|(nic, binding)| {
                Some((
                    NetworkBinding {
                        device: nic.name.clone(),
                        address: binding.socket().local_addr().ok()?,
                    },
                    Arc::downgrade(binding.socket()),
                ))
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
