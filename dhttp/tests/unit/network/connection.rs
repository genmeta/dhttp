use super::*;
use std::collections::HashMap;

#[test]
fn same_names_reuse_one_entry_across_handles_and_anonymous_clients_are_distinct() {
    let key = |local| ConnectionKey {
        local,
        remote: Arc::from("bob.dhttp.net"),
    };
    let named = || key(Some(crate::endpoint::test_support::named("alice")));
    let entries = HashMap::from([(named(), "named"), (key(None), "anonymous")]);
    assert_eq!(entries.get(&named()), Some(&"named"));
    assert_eq!(entries.get(&key(None)), Some(&"anonymous"));
}

#[test]
fn different_origin_ports_do_not_share_connections() {
    let key = |remote: &str| ConnectionKey {
        local: Some(crate::endpoint::test_support::named("alice")),
        remote: Arc::from(remote),
    };
    let entries = HashMap::from([
        (key("ddns.genmeta.net:4433"), "first"),
        (key("ddns.genmeta.net:8443"), "second"),
    ]);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries.get(&key("ddns.genmeta.net:4433")), Some(&"first"));
    assert_eq!(entries.get(&key("ddns.genmeta.net:8443")), Some(&"second"));
}
