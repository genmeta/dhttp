#[path = "../src/lib.rs"]
pub mod implementation;
pub use implementation::*;

mod support;

use dquic::{Dock, Role, RootCerts, Transport, dbasis::EndpointAddr, qtls::PemObject};
use std::{fs, time::Duration};
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn crossed_dials_keep_the_peer_with_its_connection() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    support::credentials::generate(
        root,
        &[("alice", "alice.dhttp.net"), ("bob", "bob.dhttp.net")],
    );
    RootCerts::set([
        CertificateDer::from_pem_slice(&fs::read(root.join("ca.crt")).unwrap()).unwrap(),
    ])
    .unwrap();
    init().await.unwrap();
    let socket = Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let alice = Endpoint::load_from_path(&root.join("alice")).await.unwrap();
    let bob = Endpoint::load_from_path(&root.join("bob")).await.unwrap();
    for endpoint in [&alice, &bob] {
        NameServices::global().unwrap().insert(
            endpoint.name(),
            [EndpointAddr::direct(socket.socket().address())].into_iter(),
        );
        endpoint
            .route(Method::GET, "/", |req, mut res| async move {
                assert_eq!(
                    req.extension::<RemoteAuthority>()?.is_none(),
                    req.uri()?.path() == "/anon"
                );
                res.shutdown().await?;
                Ok(())
            })
            .unwrap();
        endpoint.listen(Scope::Loopback).await.unwrap();
    }

    tokio::time::timeout(Duration::from_secs(10), async {
        // Both peers start dialing before the current-thread executor can complete a handshake.
        let (a, b) = tokio::try_join!(
            ClientAction::get(&alice, "https://bob~/"),
            ClientAction::get(&bob, "https://alice~/")
        )
        .unwrap();
        let a_key = a.0.extension::<LocalAuthority>().unwrap();
        let b_key = b.0.extension::<LocalAuthority>().unwrap();
        for (mut req, res) in [a, b] {
            req.shutdown().await.unwrap();
            res.head_ready().await.unwrap();
        }
        let pools = pool::Pools::global();
        for (owner, key, target, preferred) in [
            (&alice, a_key, bob.name(), Role::Client),
            (&bob, b_key, alice.name(), Role::Server),
        ] {
            assert!(pools.get_connection(None, target).is_none());
            let name = owner.name().to_ascii_uppercase();
            let (local, ..) = pools.get_connection(Some(&name), target).unwrap();
            assert_eq!(local, key);
            let peers = pools.get(local);
            // The server's handshake callback may run after the client opened its first stream.
            let (outgoing, incoming) = loop {
                let (outgoing, _) = peers.get(target, Role::Client).unwrap();
                let (incoming, _) = peers.get(target, Role::Server).unwrap();
                if outgoing.quic_connection().role() == Role::Client
                    && incoming.quic_connection().role() == Role::Server
                {
                    break (outgoing, incoming);
                }
                tokio::task::yield_now().await;
            };
            for h3 in [outgoing, incoming] {
                let (mut req, res) = h3.get("/both").await.unwrap();
                req.shutdown().await.unwrap();
                res.head_ready().await.unwrap();
            }
            let (chosen, identity) = peers.get(target, preferred).unwrap();
            let (mut req, res) = ClientAction::get(owner, format!("https://{target}/selected"))
                .await
                .unwrap();
            let remote = res.extension::<RemoteAuthority>().unwrap().unwrap();
            assert!(std::ptr::eq(identity.certificates(), remote.certificates()));
            req.shutdown().await.unwrap();
            res.head_ready().await.unwrap();
            if preferred == Role::Server {
                drop(chosen.goaway());
                let (fallback, other) = peers.get(target, preferred).unwrap();
                assert_eq!(fallback.quic_connection().role(), Role::Client);
                assert!(!std::ptr::eq(identity.certificates(), other.certificates()));
                assert_eq!(other.name(), target);
            }
        }
        // Dismissing Alice only removes her local pool.
        let anonymous = ArcH3Endpoint::anonymous();
        let (mut req, res) = anonymous.get("https://alice~/anon").await.unwrap();
        req.shutdown().await.unwrap();
        res.head_ready().await.unwrap();
        let (alice_name, bob_name) = (alice.name(), bob.name());
        assert!(pools.get_connection(None, alice_name).is_some());
        assert!(pools.get_connection(Some(bob_name), alice_name).is_some());
        ArcH3Endpoint::from(alice.clone()).dismiss();
        assert!(pools.get_connection(Some(alice_name), bob_name).is_none());
        alice
            .route(Method::GET, "/", |_, mut res| async move {
                res.set_status(StatusCode::NO_CONTENT);
                res.shutdown().await?;
                Ok(())
            })
            .unwrap();
        alice.listen(Scope::Loopback).await.unwrap();
        // Existing connections keep Alice's original routes.
        for (mut req, res) in [
            anonymous.get("https://alice~/anon").await.unwrap(),
            ClientAction::get(&bob, "https://alice~/new").await.unwrap(),
        ] {
            req.shutdown().await.unwrap();
            res.head_ready().await.unwrap();
            assert_eq!(res.status().unwrap(), StatusCode::OK);
        }
        assert!(pools.get_connection(None, alice_name).is_some());
        assert!(pools.get_connection(Some(bob_name), alice_name).is_some());

        // Both clients can dial the new registration after releasing their old pools.
        anonymous.dismiss();
        ArcH3Endpoint::from(bob.clone()).dismiss();
        let anonymous = ArcH3Endpoint::anonymous();
        for (mut req, res) in [
            anonymous.get("https://alice~/anon").await.unwrap(),
            ClientAction::get(&bob, "https://alice~/new").await.unwrap(),
        ] {
            req.shutdown().await.unwrap();
            res.head_ready().await.unwrap();
            assert_eq!(res.status().unwrap(), StatusCode::NO_CONTENT);
        }
    })
    .await
    .unwrap();
}
