mod support;

use dhttp::{
    ArcH3Endpoint, ClientAction, Endpoint, H3EndpointRegistry, Load, LocalAuthority, Read,
    RemoteAuthority, Request, Response, Scope, Shortcut, Write,
};
use dquic::{CertificateDer, Dock, RootCerts, dbasis::EndpointAddr, qtls::PemObject};
use std::{fs, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_and_anonymous_requests_over_udp() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    support::credentials::generate(
        root,
        &[("custom", "server.dhttp.net"), ("alice", "alice.dhttp.net")],
    );
    assert!(Endpoint::load_from_path(&root.join("alice")).await.is_err());
    assert!(matches!(
        RootCerts::certificates(),
        Err(dquic::qtls::TlsConfigError::RootCertsNotSet)
    ));
    RootCerts::set([
        CertificateDer::from_pem_slice(&fs::read(root.join("ca.crt")).unwrap()).unwrap(),
    ])
    .unwrap();
    let alice = Endpoint::load_from_path(&root.join("alice")).await.unwrap();
    let server = Endpoint::load_from_name_and_path("Server~", &root.join("custom"))
        .await
        .unwrap();
    assert_eq!(server.name(), "server.dhttp.net");
    assert!(alice.ssl().unwrap().ends_with("alice/ssl"));
    assert!(alice.app().unwrap().ends_with("alice/app"));
    assert!(alice.log().unwrap().ends_with("alice/log"));
    assert!(alice.lib().unwrap().ends_with("alice/lib"));
    fs::write(root.join("alice/ssl/stapling.ocsp"), b"invalid").unwrap();
    assert!(Endpoint::load_from_path(&root.join("alice")).await.is_err());
    dhttp::init().await.unwrap();
    let socket = Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let peer = EndpointAddr::direct(socket.socket().address());
    for key in ["server.dhttp.net", "server.dhttp.net:70000"] {
        dhttp::NameServices::global()
            .unwrap()
            .insert(key, [peer].into_iter());
    }
    let callback = std::sync::Arc::new(());
    let alive = std::sync::Arc::downgrade(&callback);
    dhttp::ServerAction::get(&alice, "/back", move |req, mut res| {
        let _keep = &callback;
        async move {
            assert_eq!(
                req.extension::<RemoteAuthority>()?.unwrap().name(),
                "server.dhttp.net"
            );
            assert_eq!(
                res.extension::<LocalAuthority>()?.unwrap().name(),
                "alice.dhttp.net"
            );
            res.write_all(b"reverse").await?;
            res.shutdown().await?;
            Ok(())
        }
    })
    .unwrap();
    async fn echo(mut req: Request<Read>, mut res: Response<Write>) -> h3x::Result<()> {
        assert!(req.extension::<LocalAuthority>()?.is_none());
        assert!(res.extension::<RemoteAuthority>()?.is_none());
        assert_eq!(
            res.extension::<LocalAuthority>()?.unwrap().name(),
            "server.dhttp.net"
        );
        let caller = req.extension::<RemoteAuthority>()?;
        let mut body = String::new();
        req.read_to_string(&mut body).await?;
        let message = format!(
            "{} {} {body}",
            caller.as_ref().map_or("anonymous", RemoteAuthority::name),
            req.path()?
        );
        res.write_all(message.as_bytes()).await?;
        res.shutdown().await?;
        Ok(())
    }
    dhttp::ServerAction::get(&server, "/", echo).unwrap();
    dhttp::ServerAction::post(&server, "/", echo).unwrap();
    dhttp::ServerAction::listen(&server, Scope::Loopback)
        .await
        .unwrap();
    assert!(
        dquic::QuicEndpointRegistry::global()
            .listener(Some(alice.name()))
            .is_none()
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        let (mut req, mut res) = alice.post("https://server~:70000/echo?q=1").await.unwrap();
        assert_eq!(
            req.extension::<LocalAuthority>().unwrap().unwrap().name(),
            alice.name()
        );
        assert!(req.extension::<RemoteAuthority>().unwrap().is_none());
        assert!(res.extension::<LocalAuthority>().unwrap().is_none());
        assert_eq!(
            res.extension::<RemoteAuthority>().unwrap().unwrap().name(),
            server.name()
        );
        assert_eq!(req.uri().unwrap(), "https://server.dhttp.net/echo?q=1");
        req.write_all(b"hello").await.unwrap();
        req.shutdown().await.unwrap();
        let mut body = String::new();
        res.read_to_string(&mut body).await.unwrap();
        assert_eq!(body, "alice.dhttp.net /echo?q=1 hello");
        assert_eq!(
            res.extension::<RemoteAuthority>().unwrap().unwrap().name(),
            server.name()
        );
        // A GET on the same target must reuse both authorities from the POST handshake.
        let local = req.extension::<LocalAuthority>().unwrap().unwrap();
        let remote = res.extension::<RemoteAuthority>().unwrap().unwrap();
        let (mut req, mut res) = alice.get("https://server~:70000/reused").await.unwrap();
        let sender = req.extension::<LocalAuthority>().unwrap().unwrap();
        let recipient = res.extension::<RemoteAuthority>().unwrap().unwrap();
        assert!(std::ptr::eq(local.certificates(), sender.certificates()));
        assert!(std::ptr::eq(
            remote.certificates(),
            recipient.certificates()
        ));
        req.shutdown().await.unwrap();
        body.clear();
        res.read_to_string(&mut body).await.unwrap();
        assert_eq!(body, "alice.dhttp.net /reused ");
        // No resolver entry for Alice. Only the accepted connection can reach her.
        let (mut req, mut res) = server.get("https://alice~/back").await.unwrap();
        assert_eq!(
            req.extension::<LocalAuthority>().unwrap().unwrap().name(),
            server.name()
        );
        assert_eq!(
            res.extension::<RemoteAuthority>().unwrap().unwrap().name(),
            alice.name()
        );
        req.shutdown().await.unwrap();
        body.clear();
        res.read_to_string(&mut body).await.unwrap();
        assert_eq!(body, "reverse");
        // A reverse request on our outbound connection is independent of our listener scopes.
        dhttp::ServerAction::listen(&alice, Scope::Internal)
            .await
            .unwrap();
        dhttp::ServerAction::get(&alice, "/back", |_, mut res| async move {
            res.write_all(b"new handler").await?;
            res.shutdown().await?;
            Ok(())
        })
        .unwrap();
        assert!(alive.upgrade().is_none());
        let (mut req, mut res) = server.get("https://alice~/back?again").await.unwrap();
        req.shutdown().await.unwrap();
        body.clear();
        res.read_to_string(&mut body).await.unwrap();
        assert_eq!(body, "new handler");
        // A stream opened before dismissal can still use the original endpoint.
        let (mut delayed, mut response) = server.get("https://alice~/back").await.unwrap();
        let old = ArcH3Endpoint::from(alice.clone());
        old.clone().dismiss();
        let current = ArcH3Endpoint::from(alice.clone());
        dhttp::ServerAction::listen(&alice, Scope::Loopback)
            .await
            .unwrap();
        old.clone().dismiss();
        assert!(old.listen(Scope::Loopback).is_err());
        assert!(current.scopes().unwrap().contains(Scope::Loopback));
        delayed.shutdown().await.unwrap();
        body.clear();
        response.read_to_string(&mut body).await.unwrap();
        assert_eq!(body, "new handler");

        let (mut req, mut res) = old.get("https://server~:70000/stale").await.unwrap();
        req.shutdown().await.unwrap();
        body.clear();
        res.read_to_string(&mut body).await.unwrap();
        assert_eq!(body, "alice.dhttp.net /stale ");

        let (mut req, mut res) = ArcH3Endpoint::anonymous()
            .get("https://server~/anon")
            .await
            .unwrap();
        assert!(req.extension::<LocalAuthority>().unwrap().is_none());
        req.shutdown().await.unwrap();
        body.clear();
        res.read_to_string(&mut body).await.unwrap();
        assert_eq!(body, "anonymous /anon ");

        let (mut req, mut res) = server.get("https://~/self").await.unwrap();
        assert_eq!(req.uri().unwrap(), "https://server.dhttp.net/self");
        req.shutdown().await.unwrap();
        body.clear();
        res.read_to_string(&mut body).await.unwrap();
        assert_eq!(body, "server.dhttp.net /self ");
    })
    .await
    .unwrap();
    ArcH3Endpoint::from(server.clone()).dismiss();
    assert!(
        H3EndpointRegistry::global()
            .try_get(Some(server.name()))
            .is_none()
    );
    assert!(
        H3EndpointRegistry::global()
            .try_get(Some(alice.name()))
            .is_some()
    );
}
