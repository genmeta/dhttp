mod support;

use dhttp::{
    ArcH3Endpoint, AsClient, AsServer, Endpoint, H3EndpointRegistry, Load, Method, Router, Scope,
    Settings, StatusCode,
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
    let bob = Endpoint::load_from_path(&root.join("bob")).await.unwrap();
    let mut initial = Router::default();
    initial
        .get("/item", |_, mut res| async move {
            res.write_all(b"get").await?;
            res.shutdown().await?;
            Ok(())
        })
        .unwrap();
    bob.serve(initial);
    AsServer::post(&bob, "/item", |_, mut res| async move {
        res.write_all(b"post").await?;
        res.shutdown().await?;
        Ok(())
    })
    .unwrap();
    let registry = H3EndpointRegistry::global();
    let endpoint = registry.try_get(Some("BOB.DHTTP.NET")).unwrap();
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
    let anonymous = ArcH3Endpoint::anonymous();
    // The client can open streams before the server accepts its Finished.
    // Use a separate discovery key so the blocked connection cannot be reused below.
    let (mut req, res) =
        tokio::time::timeout(Duration::from_secs(5), anonymous.get("https://bob~:1/item"))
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
        let (mut req, res) = anonymous.get("https://bob~/missing").await.unwrap();
        req.shutdown().await.unwrap();
        res.head_ready().await.unwrap();
        assert_eq!(res.status().unwrap(), StatusCode::NOT_FOUND);

        for path in ["/item/detail", "/item/files/", "/"] {
            AsServer::get(&bob, path, move |_, mut res| async move {
                res.write_all(path.as_bytes()).await?;
                res.shutdown().await?;
                Ok(())
            })
            .unwrap();
        }
        for (method, path, expected) in [
            (Method::GET, "/item?q=1", "get"),
            (Method::POST, "/item?q=1", "post"),
            (Method::GET, "/item/detail/a/b?q=1", "/item/detail"),
            (Method::GET, "/item/files/a", "/item/files/"),
            (Method::GET, "/item/other/a", "get"),
            (Method::POST, "/item/detail/a", "post"),
            (Method::GET, "/items", "/"),
            (Method::GET, "/missing?q=1", "/"),
        ] {
            let (mut req, mut res) = anonymous
                .execute(method, format!("https://bob~{path}"))
                .await
                .unwrap();
            req.shutdown().await.unwrap();
            let mut body = String::new();
            res.read_to_string(&mut body).await.unwrap();
            assert_eq!(body, expected, "{path}");
        }
        let (mut req, res) = anonymous.post("https://bob~/missing").await.unwrap();
        req.shutdown().await.unwrap();
        res.head_ready().await.unwrap();
        assert_eq!(res.status().unwrap(), StatusCode::NOT_FOUND);

        let mut router = Router::default();
        let respond = |status| {
            move |_, mut res: dhttp::Response<dhttp::Write>| async move {
                res.set_status(status);
                res.shutdown().await?;
                Ok(())
            }
        };
        router.get("/new", respond(StatusCode::OK)).unwrap();
        router.post("/new", respond(StatusCode::CREATED)).unwrap();
        router.put("/new", respond(StatusCode::ACCEPTED)).unwrap();
        router
            .insert(Method::GET, "/new", respond(StatusCode::NO_CONTENT))
            .unwrap();
        assert!(
            router
                .insert(Method::GET, "/new?q=1", respond(StatusCode::OK))
                .is_err()
        );
        bob.listen(Scope::Internal).await.unwrap();
        bob.serve(router);
        assert!(endpoint.scopes().unwrap().contains(Scope::Internal));

        // The existing connection sees the replacement, including removed routes.
        for (method, path, status) in [
            (Method::GET, "/new", StatusCode::NO_CONTENT),
            (Method::POST, "/new", StatusCode::CREATED),
            (Method::PUT, "/new", StatusCode::ACCEPTED),
            (Method::GET, "/item", StatusCode::NOT_FOUND),
            (Method::POST, "/item", StatusCode::NOT_FOUND),
            (Method::GET, "/missing", StatusCode::NOT_FOUND),
        ] {
            let (mut req, res) = anonymous
                .execute(method, format!("https://bob~{path}"))
                .await
                .unwrap();
            req.shutdown().await.unwrap();
            res.head_ready().await.unwrap();
            assert_eq!(res.status().unwrap(), status, "{path}");
        }

        // Updating scopes preserves the replacement. Only new connections use the zero budget.
        bob.listen(Scope::Loopback).await.unwrap();
        endpoint.set_settings(Settings::new(0u32.into(), 0u32.into(), 0u32.into()));
        let (mut req, res) = anonymous.get("https://bob~/new").await.unwrap();
        req.shutdown().await.unwrap();
        res.head_ready().await.unwrap();
        assert_eq!(res.status().unwrap(), StatusCode::NO_CONTENT);
        let (mut req, res) = anonymous.get("https://bob~:2/new").await.unwrap();
        let _ = req.shutdown().await;
        assert!(res.head_ready().await.is_err());
    })
    .await
    .unwrap();

    assert!(registry.try_get(None).is_some());
    assert!(anonymous.listen(Scope::Loopback).is_err());
    anonymous.dismiss();
    assert!(registry.try_get(None).is_none());
    ArcH3Endpoint::from(bob).dismiss();
}
