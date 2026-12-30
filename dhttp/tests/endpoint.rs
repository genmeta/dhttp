mod support;

use std::{fs, io, path::Path};

use dhttp::{ArcH3Endpoint, AsClient, DhttpNameExt, Endpoint, Error, Load};

#[test]
fn names_must_be_concrete_and_cannot_escape_the_profile_directory() {
    for name in ["alice", "Alice~", "ALICE.dhttp.net"] {
        assert_eq!(name.full_name().as_deref(), Some("alice.dhttp.net"));
    }
    for name in [
        "",
        "~",
        "../name",
        "*.name",
        "a..b",
        "_user",
        "a/b",
        "foo:1",
        "name.",
        "name\\path",
    ] {
        assert!(name.full_name().is_none(), "{name}");
    }
}

#[tokio::test]
async fn invalid_profile_names_fail_before_reading_credentials() {
    assert!(matches!(
        Endpoint::load("_user").await,
        Err(Error::InvalidRequest(_))
    ));
    assert!(matches!(
        Endpoint::load_from_name_and_path("_user", Path::new("profiles/alice")).await,
        Err(Error::InvalidRequest(_))
    ));
    assert!(matches!(
        Endpoint::load_from_path(Path::new("profiles/_user")).await,
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::InvalidInput
    ));
}

#[tokio::test]
async fn malformed_certificate_reports_its_path_before_opening_the_key() {
    let dir = tempfile::tempdir().unwrap();
    let ssl = dir.path().join("ssl");
    fs::create_dir(&ssl).unwrap();
    let cert = ssl.join("fullchain.crt");
    let malformed = "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n";
    fs::write(&cert, malformed).unwrap();

    assert!(matches!(
        Endpoint::load_from_name_and_path("alice", dir.path()).await,
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::InvalidData
            && error.to_string().contains(&cert.display().to_string())
    ));
}

#[tokio::test]
async fn private_key_permissions_are_checked_before_decoding() {
    let dir = tempfile::tempdir().unwrap();
    support::credentials::generate(dir.path(), &[("alice", "alice.dhttp.net")]);
    let profile = dir.path().join("alice");
    let key = profile.join("ssl").join("privkey.pem");
    fs::remove_file(&key).unwrap();
    let invalid_der = "-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n";
    fs::write(&key, invalid_der).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        for mode in [0o600, 0o440] {
            fs::set_permissions(&key, fs::Permissions::from_mode(mode)).unwrap();
            assert!(matches!(
                Endpoint::load_from_path(&profile).await,
                Err(Error::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied
                    && error.to_string().contains("privkey.pem")
            ));
        }
        fs::set_permissions(&key, fs::Permissions::from_mode(0o400)).unwrap();
    }
    assert!(matches!(
        Endpoint::load_from_path(&profile).await,
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::InvalidData
            && error.to_string().contains(&key.display().to_string())
    ));
}

#[tokio::test]
async fn bad_targets_fail_before_dialing() {
    let anonymous = ArcH3Endpoint::anonymous();
    for uri in [
        "/path",
        "https://~/",
        "http://unsafe/",
        "https://user@example.org/",
        "https://example.org:70000/",
        "https://example.org:abc/",
        "dhttp://example.org/",
    ] {
        assert!(
            matches!(anonymous.get(uri).await, Err(Error::InvalidRequest(_))),
            "{uri}"
        );
    }
}
