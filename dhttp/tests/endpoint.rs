use dhttp::{DhttpNameExt, Error};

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
async fn bad_targets_fail_before_dialing() {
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
            matches!(dhttp::get(uri).await, Err(Error::InvalidRequest(_))),
            "{uri}"
        );
    }
}
