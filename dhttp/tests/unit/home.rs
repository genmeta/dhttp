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
