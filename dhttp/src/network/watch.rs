use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use dquic::{Dock, UdpSocket};
use netwatcher::{AsyncWatch, Interface, Update, async_adapter::Tokio};
use tokio::time::Instant;

use super::{
    BindState, Network, NicAndIpClass, best_address, filter_eligible,
    ipv6::{self, Status},
    local_addr,
};
use crate::Result;

impl Network {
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

    pub(super) async fn watch_dog(self: Arc<Self>, mut watcher: AsyncWatch) {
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
}
