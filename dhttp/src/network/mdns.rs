use std::{sync::Arc, time::Duration};

use dquic::{
    NameServices, UdpSocket,
    dbasis::{EndpointAddr, Scope},
};

use super::{BindState, Network, NicAndIpClass};

impl Network {
    pub(super) fn sync_mdns(self: &Arc<Self>, socket: &UdpSocket, join: bool) {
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
