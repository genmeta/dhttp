use super::*;

#[test]
fn expands_shorthand_and_identifies_remote() {
    let (uri, remote) = resolve_request_uri(
        Some("alice.dhttp.net"),
        "https://bob~/upload?q=1".parse().unwrap(),
    )
    .unwrap();
    assert_eq!(uri.to_string(), "https://bob.dhttp.net/upload?q=1");
    assert_eq!(remote, "bob.dhttp.net");

    let (uri, remote) =
        resolve_request_uri(Some("alice.dhttp.net"), "https://~/self".parse().unwrap()).unwrap();
    assert_eq!(uri.to_string(), "https://alice.dhttp.net/self");
    assert_eq!(remote, "alice.dhttp.net");

    let (uri, remote) =
        resolve_request_uri(Some("alice.dhttp.net"), "https://Bob/x".parse().unwrap()).unwrap();
    assert_eq!(uri.to_string(), "https://Bob/x");
    assert_eq!(remote, "bob");
}

#[test]
fn preserves_dns_origins_and_ports_for_bootstrap() {
    for (input, expected) in [
        ("https://ddns.genmeta.net/api/v2/lookup", "ddns.genmeta.net"),
        (
            "https://DDNS.Genmeta.Net:4433/api/v2/publish",
            "ddns.genmeta.net:4433",
        ),
        ("https://localhost:8443/lookup", "localhost:8443"),
        (
            "https://ddns.genmeta.net.:443/lookup",
            "ddns.genmeta.net:443",
        ),
    ] {
        let (_, remote) = resolve_request_uri(None, input.parse().unwrap()).unwrap();
        assert_eq!(remote, expected);
    }
}

#[test]
fn dhttp_sequence_is_preserved_without_becoming_a_transport_port() {
    let (uri, remote) = resolve_request_uri(None, "https://bob~:70000/x".parse().unwrap()).unwrap();
    assert_eq!(uri.to_string(), "https://bob.dhttp.net:70000/x");
    assert_eq!(remote, "bob.dhttp.net");
}

#[test]
fn rejects_unusable_dns_origins_before_connecting() {
    for input in [
        "https://ddns.genmeta.net:70000/lookup",
        "https://ddns.genmeta.net:0/lookup",
        "https://ddns.genmeta.net:/lookup",
        "https://127.0.0.1:4433/lookup",
        "https://[::1]:4433/lookup",
        "https://bad_name.example/lookup",
        "https://ddns.genmeta.net../lookup",
    ] {
        assert!(
            resolve_request_uri(None, input.parse().unwrap()).is_err(),
            "{input}"
        );
    }
}

#[test]
fn preserves_decorated_authority_when_expanding() {
    let uri = "https://alice@Reimu.Pilot~:443/api".parse().unwrap();
    let expanded = expand_uri(Some("self.host"), uri).unwrap();
    assert_eq!(
        expanded.to_string(),
        "https://alice@reimu.pilot.dhttp.net:443/api"
    );
    let uri = "https://a~b/api".parse().unwrap();
    assert_eq!(
        expand_uri(None, uri).unwrap().to_string(),
        "https://a.dhttp.netb/api"
    );
}

#[test]
fn rejects_invalid_request_authorities() {
    for (base, uri) in [
        (Some("alice.dhttp.net"), "ftp://bob~/x"),
        (Some("alice.dhttp.net"), "/x"),
        (Some("alice.dhttp.net"), "https://bad_name/x"),
        (None, "https://~/x"),
        (None, "https://bad_name~/x"),
    ] {
        assert!(
            matches!(
                resolve_request_uri(base, uri.parse().unwrap()),
                Err(Error::InvalidRequest(_))
            ),
            "{uri}"
        );
    }
}

#[test]
fn normalizes_short_and_full_dhttp_names() {
    assert_eq!(normalize_name("Alice"), Some("alice.dhttp.net".into()));
    assert_eq!(normalize_name("alice~"), Some("alice.dhttp.net".into()));
    assert_eq!(
        normalize_name("ALICE.DHTTP.NET"),
        Some("alice.dhttp.net".into())
    );
    assert_eq!(normalize_name(""), None);
    assert_eq!(normalize_name("bad_name"), None);
}
