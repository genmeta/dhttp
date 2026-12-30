//! HTTP/3 connections grouped by local authority, then by the remote discovery key.
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, LazyLock, Mutex},
};

use dquic::{ArcConnection, Role, Transport, ddns::DhttpNameExt};
use h3x::{H3Connection, H3ErrorCode, Settings};

use crate::{LocalAuthority, RemoteAuthority};

pub(crate) type H3Conn = H3Connection<ArcConnection>;

#[derive(Default)]
pub(crate) struct Pools(Mutex<HashMap<Option<LocalAuthority>, Pool>>);

impl Pools {
    pub(crate) fn global() -> &'static Self {
        static POOLS: LazyLock<Pools> = LazyLock::new(Default::default);
        &POOLS
    }

    // Before a handshake we have the endpoint name, but no LocalAuthority yet.
    pub(crate) fn get_connection(
        &self,
        name: Option<&str>,
        target: &str,
    ) -> Option<(Option<LocalAuthority>, RemoteAuthority, H3Conn)> {
        let pools = self.0.lock().unwrap();
        let (local, pool) = match name {
            None => pools.get_key_value(&None)?,
            Some(name) => pools.iter().find(|(key, _)| {
                key.as_ref()
                    .is_some_and(|a| a.name().eq_ignore_ascii_case(name))
            })?,
        };
        // Both ends prefer the connection initiated by the smaller name.
        let preferred =
            if name.is_some_and(|n| n.to_ascii_lowercase().as_str() > target.split_by_colon().0) {
                Role::Server
            } else {
                Role::Client
            };
        let (h3, remote) = pool.get(target, preferred)?;
        Some((local.clone(), remote, h3))
    }

    pub(crate) fn get(&self, local: Option<LocalAuthority>) -> Pool {
        self.0.lock().unwrap().entry(local).or_default().clone()
    }

    pub(crate) fn remove(&self, name: Option<&str>) {
        let mut pools = self.0.lock().unwrap();
        pools.retain(|local, _| match (local, name) {
            (None, None) => false,
            (Some(local), Some(name)) => !local.name().eq_ignore_ascii_case(name),
            _ => true,
        });
    }
}

#[derive(Default)]
struct Entry {
    next_id: u64,
    connections: BTreeMap<u64, (H3Conn, RemoteAuthority)>,
}

#[derive(Clone, Default)]
pub(crate) struct Pool {
    entries: Arc<Mutex<HashMap<String, Entry>>>,
}

impl Pool {
    pub(crate) fn add(
        &self,
        key: &str,
        quic: ArcConnection,
        remote: RemoteAuthority,
        settings: Settings,
    ) -> h3x::Result<H3Conn> {
        // A DHTTP discovery sequence is not an HTTP port.
        let host = key.split_by_colon().0;
        let origin = if host.is_dhttp_name() { host } else { key };
        let mut entries = self.entries.lock().unwrap();
        let entry = entries.entry(key.to_owned()).or_default();
        let id = entry.next_id;
        entry.next_id = id.checked_add(1).ok_or_else(|| {
            H3ErrorCode::ExcessiveLoad.connection("connection pool IDs exhausted")
        })?;

        // Like h3x, retain the counter so a late callback cannot evict a replacement.
        let weak = Arc::downgrade(&self.entries);
        let key = Arc::<str>::from(key);
        let evict = move || {
            if let Some(entries) = weak.upgrade() {
                let removed = entries
                    .lock()
                    .unwrap()
                    .get_mut(&*key)
                    .and_then(|entry| entry.connections.remove(&id));
                drop(removed);
            }
        };
        let on_error = evict.clone();
        let h3 = H3Connection::reusable(
            quic,
            origin,
            settings,
            Arc::new(move |_| on_error()),
            Arc::new(move |_| evict()),
        )?;
        entry.connections.insert(id, (h3.clone(), remote));
        Ok(h3)
    }

    pub(crate) fn get(&self, key: &str, preferred: Role) -> Option<(H3Conn, RemoteAuthority)> {
        let entries = self.entries.lock().unwrap();
        let connections = &entries.get(key)?.connections;
        connections
            .values()
            .find(|(h3, _)| h3.quic_connection().role() == preferred)
            .or_else(|| connections.values().next())
            .cloned()
    }
}
