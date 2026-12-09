use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use qbase::role::Role as QuicRole;
use qbase::{
    cid::ConnectionId,
    handshake::HandshakeFacts,
    param::{ArcParameters, ClientParameters, ServerParameters},
    sid::handy::DemandConcurrency,
};
use qtransport::{
    ArcLocalCids, ArcRemoteCids, CidRegistry, Paths,
    keys::ArcKeys,
    packet::channel,
    router::QuicRouter,
    space::{DataSpace, InitialSpace},
    terminate::ArcTerminator,
};

#[path = "credentials.rs"]
mod credentials;
#[path = "endpoint.rs"]
mod endpoint;

fn key_material(odcid: ConnectionId) -> (ArcKeys, qtls::OneRttKeyMaterial) {
    let home = tempfile::tempdir().unwrap();
    const SERVER_NAME: &str = "transport-fixture.dhttp.net";
    credentials::generate(home.path(), &[("server", SERVER_NAME)]);
    let identity = endpoint::load_identity(&home.path().join("server"), SERVER_NAME);
    let ca = std::fs::read(home.path().join("ca.crt")).unwrap();
    let roots = rustls_pemfile::certs(&mut ca.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    qtls::RootCerts::set(roots).unwrap();

    let provider = Arc::new(qtls::default_provider());
    let client = qtls::TlsClient::new(qtls::ClientTlsConfig {
        provider: provider.clone(),
        alpn: vec![h3x::ALPN.to_vec()],
        authority: None,
        resumption: qtls::ClientResumptionConfig::Disabled,
        limits: Default::default(),
    })
    .unwrap();
    let server = qtls::TlsServer::new(qtls::ServerTlsConfig {
        authority: qtls::LocalAuthority::from_signing_key(
            identity.name().into(),
            identity.cert_chain().to_vec(),
            identity.signing_key().clone(),
            identity.ocsp().to_vec(),
        )
        .unwrap(),
        provider,
        alpn: vec![h3x::ALPN.to_vec()],
        resumption: qtls::ServerResumptionConfig::Disabled,
        limits: Default::default(),
    })
    .unwrap();
    qtls::RootCerts::set([include_bytes!("../../root.der").as_slice().into()]).unwrap();

    let version = qtls::QuicVersion::V1;
    let initial = ArcKeys::new(Arc::new(
        client.initial_keys(version, odcid.as_ref()).unwrap(),
    ));
    let mut peers = [
        client
            .start(qtls::ClientStart {
                server_name: SERVER_NAME.try_into().unwrap(),
                quic_version: version,
                local_transport_parameters: Bytes::new(),
            })
            .unwrap(),
        server.start(version, Bytes::new()).unwrap(),
    ];
    loop {
        let mut progressed = false;
        for index in 0..peers.len() {
            while let Some(event) = peers[index].next_event() {
                match event {
                    qtls::TlsEvent::WriteCrypto { epoch, bytes } => {
                        peers[1 - index].receive_crypto(epoch, &bytes).unwrap();
                        progressed = true;
                    }
                    qtls::TlsEvent::InstallKeys(qtls::InstalledKeys::OneRtt(keys))
                        if index == 0 =>
                    {
                        return (initial, keys);
                    }
                    _ => {}
                }
            }
        }
        assert!(
            progressed,
            "TLS exchange stopped before installing application keys"
        );
    }
}

pub fn connection(alpn: &'static [u8]) -> (qconn::ArcConnection, ArcTerminator) {
    let role = QuicRole::Client;
    let scid = ConnectionId::from_slice(b"client");
    let odcid = ConnectionId::from_slice(b"original");
    let (initial_keys, data_keys) = key_material(odcid);
    let facts = Arc::new(HandshakeFacts::with_role(role));
    let reliable = qconn::ArcReliableFrames::with_capacity(0);
    let parameters = ArcParameters::new(
        role,
        Arc::new(ClientParameters::default()),
        Arc::new(ServerParameters::default()),
    );
    let streams = qconn::DataStreams::new(
        parameters,
        Box::new(DemandConcurrency),
        reliable.clone(),
        Default::default(),
    );
    let initial = Arc::new(InitialSpace::new(scid, initial_keys, None, facts.clone()));
    let data = Arc::new(DataSpace::new(
        scid,
        data_keys.into(),
        streams,
        reliable.clone(),
        3,
        facts.clone(),
    ));
    let router = Arc::new(QuicRouter::new());
    let (inbox, _) = channel::new();
    let local = ArcLocalCids::new(
        role,
        odcid,
        scid,
        router.registry_on_issuing_scid(inbox, reliable.clone()),
    );
    let remote = ArcRemoteCids::client(odcid, reliable.clone());
    let paths = Paths::new(
        initial,
        facts,
        CidRegistry::new(local, remote),
        reliable,
        Duration::ZERO,
        Duration::ZERO,
    );
    paths.terminator.register(Arc::new(data.streams.clone()));
    let close = paths.terminator.clone();
    (
        qconn::ArcConnection::new(Bytes::from_static(alpn), data, paths),
        close,
    )
}
