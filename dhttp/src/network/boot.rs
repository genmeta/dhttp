use std::{collections::HashMap, io, net::SocketAddr, sync::Arc};

use dquic::{Dock, NameServices, RootCerts, UdpSocket, dbasis::net::Family, qtls::TlsConfigError};
use futures::StreamExt;
use netwatcher::{AsyncWatch, Interface, async_adapter::Tokio};
use tokio::sync::OnceCell;

use super::{Network, local_addr};
use crate::{CertificateDer, DHTTP_ROOT_CA_DER, Result};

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
}
