use std::{io, path::Path};

use dhttp::{ArcH3Endpoint, ClientAction, DhttpNameExt, Endpoint, Error, Load};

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
