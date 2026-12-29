mod support;

use dhttp::{
    ArcH3Endpoint, EndpointExt, H3EndpointRegistry, Scope, ServerAction, Settings, StatusCode,
};
use dquic::{CertificateDer, Dock, RootCerts, dbasis::EndpointAddr, qtls::PemObject};
use std::{fs, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn routes_are_live_but_settings_are_per_connection() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    support::credentials::generate(root, &[("bob", "bob.dhttp.net")]);
    RootCerts::set([
        CertificateDer::from_pem_slice(&fs::read(root.join("ca.crt")).unwrap()).unwrap(),
    ])
    .unwrap();
    let bob = dhttp::load_from(&root.join("bob")).await.unwrap();
    bob.get("/item", |_, mut res| async move {
        res.write_all(b"get").await?;
        res.shutdown().await?;
        Ok(())
    })
    .unwrap();
    bob.post("/item", |_, mut res| async move {
        res.write_all(b"post").await?;
        res.shutdown().await?;
        Ok(())
    })
    .unwrap();
    let registry = H3EndpointRegistry::global();
    let endpoint = registry.get(Some("BOB.DHTTP.NET")).unwrap();
    assert!(endpoint.scopes().is_none());

    dhttp::init().await.unwrap();
    let socket = Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    for target in ["bob.dhttp.net", "bob.dhttp.net:1", "bob.dhttp.net:2"] {
        dhttp::NameServices::global().unwrap().insert(
            target,
            [EndpointAddr::direct(socket.socket().address())].into_iter(),
        );
    }
    bob.listen(Scope::Internal).await.unwrap();
    assert!(endpoint.scopes().unwrap().contains(Scope::Internal));
    // The client can open streams before the server accepts its Finished.
    // Use a separate discovery key so the blocked connection cannot be reused below.
    let (mut req, res) =
        tokio::time::timeout(Duration::from_secs(5), dhttp::get("https://bob~:1/item"))
            .await
            .unwrap()
            .unwrap();
    req.shutdown().await.unwrap();
    assert!(!matches!(
        tokio::time::timeout(Duration::from_millis(250), res.head_ready()).await,
        Ok(Ok(_))
    ));
    bob.listen(Scope::Loopback).await.unwrap();
    assert!(endpoint.scopes().unwrap().contains(Scope::Loopback));

    tokio::time::timeout(Duration::from_secs(10), async {
        for (method, expected) in [(dhttp::Method::GET, "get"), (dhttp::Method::POST, "post")] {
            let (mut req, mut res) = dhttp::execute(method, "https://bob~/item?q=1")
                .await
                .unwrap();
            req.shutdown().await.unwrap();
            let mut body = String::new();
            res.read_to_string(&mut body).await.unwrap();
            assert_eq!(body, expected);
        }
        let (mut req, res) = dhttp::get("https://bob~/missing").await.unwrap();
        req.shutdown().await.unwrap();
        res.head_ready().await.unwrap();
        assert_eq!(res.status().unwrap(), StatusCode::NOT_FOUND);

        // A zero header budget rejects the next handshake's HTTP requests.
        endpoint.set_settings(Settings::new(0u32.into(), 0u32.into(), 0u32.into()));
        bob.get("/item", |_, mut res| async move {
            res.set_status(StatusCode::NO_CONTENT);
            res.shutdown().await?;
            Ok(())
        })
        .unwrap();
        let (mut req, res) = dhttp::get("https://bob~/item").await.unwrap();
        req.shutdown().await.unwrap();
        res.head_ready().await.unwrap();
        assert_eq!(res.status().unwrap(), StatusCode::NO_CONTENT);
        let (mut req, res) = dhttp::get("https://bob~:2/item").await.unwrap();
        let _ = req.shutdown().await;
        assert!(res.head_ready().await.is_err());
    })
    .await
    .unwrap();

    let anonymous = registry.get(None).unwrap();
    assert!(anonymous.listen(Scope::Loopback).is_err());
    anonymous.dismiss();
    assert!(registry.get(None).is_none());
    ArcH3Endpoint::from(bob).dismiss();
    dhttp::shutdown().await.unwrap();
}
