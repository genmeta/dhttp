use std::fs;

use super::*;

#[test]
fn normalizes_concrete_and_wildcard_names() {
    assert_eq!(
        normalize_identity_name(" Alice.Example~ ").as_deref(),
        Some("alice.example.dhttp.net"),
    );
    assert!(normalize_identity_name("*.example").is_none());
    assert!(normalize_identity_name("alice_example").is_none());
    assert!(normalize_identity_name("../alice").is_none());
    assert_eq!(
        normalize_profile_name(" *.Example~ ").as_deref(),
        Some("*.example.dhttp.net"),
    );
    assert!(normalize_profile_name("*.*.example").is_none());
}

#[test]
fn discovers_only_canonical_profiles_with_real_ssl_directories() {
    let root = tempfile::tempdir().unwrap();
    let home = IdentityHome::for_user_home_dir(root.path());
    for path in [
        "zeta/ssl",
        "alpha/ssl",
        "barren",
        "Alice/ssl",
        "full.dhttp.net/ssl",
    ] {
        fs::create_dir_all(home.join(path)).unwrap();
    }
    fs::write(home.join("regular"), "").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(home.join("alpha"), home.join("alias")).unwrap();
        fs::create_dir(home.join("foreign")).unwrap();
        symlink(home.join("zeta/ssl"), home.join("foreign/ssl")).unwrap();
    }
    let profiles = home.discover_identity_profiles().unwrap();
    let names: Vec<_> = profiles.iter().map(IdentityProfile::name).collect();
    assert_eq!(names, ["alpha.dhttp.net", "zeta.dhttp.net"]);
    assert_eq!(
        home.identity_profile("ZETA~").unwrap().key_path(),
        home.join("zeta/ssl/privkey.pem"),
    );
}

#[tokio::test]
async fn refreshes_invalid_cached_staple_only_after_verifying_responder_reply() {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = tempfile::tempdir().unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!("http://{address}/ocsp?source=fixture");
    crate::test_support::credentials::generate_with_ocsp_responder(
        root.path(),
        &[("alice", "alice.dhttp.net"), ("bob", "bob.dhttp.net")],
        Some(&url),
    );
    let home = IdentityHome::new(root.path().to_path_buf());
    let alice = home.identity_profile("alice").unwrap();
    let bob = home.identity_profile("bob").unwrap();
    let mut chain = fs::read(alice.cert_path()).unwrap();
    chain.extend(fs::read(root.path().join("ca.crt")).unwrap());
    fs::write(alice.cert_path(), chain).unwrap();
    let valid = alice.load_ocsp().await.unwrap();
    let wrong_leaf = bob.load_ocsp().await.unwrap();
    fs::write(alice.ocsp_path(), b"invalid cached response").unwrap();

    let expected = valid.clone();
    let serve = tokio::spawn(async move {
        for response in [wrong_leaf, expected] {
            let (socket, _) = listener.accept().await.unwrap();
            let (headers, body) = crate::test_ocsp_http::respond(socket, "200 OK", &response).await;
            assert!(headers.starts_with("POST /ocsp?source=fixture HTTP/1.1\r\n"));
            assert!(headers.contains("content-type: application/ocsp-request\r\n"));
            assert!(!body.is_empty());
        }
    });

    assert!(alice.load_endpoint_with_ocsp(&[]).await.is_err());
    assert_eq!(alice.load_ocsp().await.unwrap(), b"invalid cached response");
    let endpoint = alice.load_endpoint_with_ocsp(&[]).await.unwrap();
    assert_eq!(endpoint.name(), Some("alice.dhttp.net"));
    assert_eq!(alice.load_ocsp().await.unwrap(), valid);
    serve.await.unwrap();

    let cached = alice.load_endpoint_with_ocsp(&[]).await.unwrap();
    assert_eq!(cached.name(), endpoint.name());
    assert_eq!(alice.load_ocsp().await.unwrap(), valid);
}

#[tokio::test]
async fn credential_loads_reject_empty_or_unreadable_profile_parts() {
    let root = tempfile::tempdir().unwrap();
    let home = IdentityHome::new(root.path().to_path_buf());
    assert_eq!(home.as_ref(), root.path());
    assert_eq!(
        home.identity_profile("../other").unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        IdentityProfile::try_from(Path::new(".."))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let profile = home.identity_profile("alice").unwrap();
    assert_eq!(profile.path(), root.path().join("alice"));
    fs::create_dir_all(profile.ssl_dir()).unwrap();
    fs::write(profile.cert_path(), []).unwrap();
    fs::write(profile.ocsp_path(), []).unwrap();
    assert_eq!(
        profile.load_certificates().await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        profile.load_ocsp().await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        profile.load_private_key().await.unwrap_err().kind(),
        io::ErrorKind::NotFound
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(profile.key_path(), b"not a private key").unwrap();
        fs::set_permissions(profile.key_path(), fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            profile.load_private_key().await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
