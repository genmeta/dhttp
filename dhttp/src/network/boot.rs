use std::{collections::HashMap, io, net::SocketAddr, sync::Arc};

use dquic::{Dock, NameServices, RootCerts, UdpSocket, dbasis::net::Family, qtls::TlsConfigError};
use futures::StreamExt;
use netwatcher::{AsyncWatch, Interface, async_adapter::Tokio};
use tokio::sync::OnceCell;

use super::{Network, local_addr};
use crate::{CertificateDer, DHTTP_BOOTSTRAP_AUTHORITY, DHTTP_ROOT_CA_DER, Result};

impl Network {
    pub(crate) async fn global() -> Result<&'static Arc<Self>> {
        static NETWORK: OnceCell<Arc<Network>> = OnceCell::const_new();
        NETWORK
            .get_or_try_init(|| async {
                Self::install_root_certs().await?;
                let services = NameServices::global()?;
                tokio::spawn(Self::bootstrap_from(
                    DHTTP_BOOTSTRAP_AUTHORITY,
                    Family::V4,
                    services,
                ));
                tokio::spawn(Self::bootstrap_from(
                    DHTTP_BOOTSTRAP_AUTHORITY,
                    Family::V6,
                    services,
                ));

                let network = Arc::new(Self::default());
                let watcher = network.launch_netio().await?;
                tokio::spawn(network.clone().watch_dog(watcher));
                Ok(network)
            })
            .await
    }

    async fn install_root_certs() -> Result<()> {
        match RootCerts::certificates() {
            Ok(_) => return Ok(()),
            Err(TlsConfigError::RootCertsNotSet) => {}
            Err(e) => return Err(e.into()),
        }

        let native = tokio::task::spawn_blocking(rustls_native_certs::load_native_certs)
            .await
            .map_err(io::Error::other)?;
        for error in native.errors {
            tracing::warn!(%error, "failed to load a system root certificate");
        }

        // RootCerts::set rejects the entire set if any trust anchor fails to parse.
        let mut roots = vec![CertificateDer::from(DHTTP_ROOT_CA_DER)];
        for cert in native.certs {
            if cert.as_ref() == DHTTP_ROOT_CA_DER {
                continue;
            }
            match webpki::anchor_from_trusted_cert(&cert) {
                Ok(_) => roots.push(cert),
                Err(error) => tracing::warn!(%error, "skipping invalid system root certificate"),
            }
        }
        Ok(RootCerts::set(roots)?)
    }

    async fn bootstrap_from(name: &str, family: Family, services: &NameServices) {
        let replies = services.resolve(name, Some(family), None);
        let Some(hosts) = std::pin::pin!(replies).next().await else {
            tracing::warn!(%family, "Get bootstrap nodes failed");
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
