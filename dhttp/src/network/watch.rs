use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use dquic::{
    Dock, NameServices,
    dbasis::{EndpointAddr, Scope},
};
use netwatcher::{AsyncWatch, Update};
use tokio::time::Instant;

use super::{
    BindState, Network, NicAndIpClass, best_address, filter_eligible,
    ipv6::{self, Status},
    local_addr,
};

impl Network {
    pub(super) async fn watch_dog(self: Arc<Self>, mut watcher: AsyncWatch) {
        loop {
            self.apply(&watcher.changed().await);
        }
    }

    pub(super) fn ifindex(&self, addr: SocketAddr) -> Option<u32> {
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
            let replacement = next.and_then(|ip| Self::try_bind(key, ip));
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
            if let Some(BindState::Living { socket, .. }) = bindings.remove(&key)
                && EndpointAddr::direct(socket.address()).scope() == Some(Scope::Internal)
                && let Err(e) = NameServices::global()
                    .and_then(|ns| ns.mdns().leave(socket.ifindex(), socket.address().ip()))
            {
                tracing::warn!(index = socket.ifindex(), ip = %socket.address().ip(), "cannot leave mDNS: {e}");
            }
            if let Some(ip) = next {
                bindings.insert(key, replacement.unwrap_or_else(|| self.revive(key, ip)));
            }
        }
    }

    pub(super) fn on_closed(self: &Arc<Self>, addr: SocketAddr, cause: io::Error) {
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
        if EndpointAddr::direct(addr).scope() == Some(Scope::Internal)
            && let Err(e) =
                NameServices::global().and_then(|ns| ns.mdns().leave(socket.ifindex(), addr.ip()))
        {
            tracing::warn!(index = socket.ifindex(), ip = %addr.ip(), "cannot leave mDNS: {e}");
        }
        bindings.insert(key, self.revive(key, addr.ip()));
    }

    fn try_bind(key: NicAndIpClass, ip: IpAddr) -> Option<BindState> {
        let addr = match key {
            NicAndIpClass::Lla(index) => local_addr(index, ip),
            _ => SocketAddr::new(ip, 0),
        };
        let socket = Dock::global()
            .use_socket(addr)
            .inspect_err(|e| tracing::warn!(%ip, "cannot bind UDP socket: {e}"))
            .ok()?;
        let addr = socket.address();
        if EndpointAddr::direct(addr).scope() == Some(Scope::Internal)
            && let Err(e) =
                NameServices::global().and_then(|ns| ns.mdns().join(socket.ifindex(), addr.ip()))
        {
            tracing::warn!(index = socket.ifindex(), ip = %addr.ip(), "cannot join mDNS: {e}");
        }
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
                if let Some(live) = Self::try_bind(key, ip) {
                    bindings.insert(key, live);
                    return;
                }
            }
        });
        BindState::Reviving { ip, died_at }
    }
}
