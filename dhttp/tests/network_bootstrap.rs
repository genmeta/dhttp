mod support;

use dhttp::{CertificateDer, DHTTP_BOOTSTRAP_AUTHORITY, DHTTP_ROOT_CA_DER, NameServices};
use dquic::{Dock, RootCerts, dbasis::EndpointAddr, qtls::PemObject};
use std::{
    env, fs,
    net::{SocketAddrV4, SocketAddrV6},
    process::Command,
};

#[test]
fn bootstrap_authority_is_embedded_at_build_time() {
    let bootstrap: http::Uri = env!("DHTTP_BOOTSTRAP_URL").trim().parse().unwrap();
    assert_eq!(
        DHTTP_BOOTSTRAP_AUTHORITY,
        bootstrap.authority().unwrap().as_str()
    );
}

#[tokio::test]
async fn stun_uses_name_service_addresses_for_both_families() {
    RootCerts::set([CertificateDer::from(DHTTP_ROOT_CA_DER)]).unwrap();
    let v4: SocketAddrV4 = "127.0.0.1:20002".parse().unwrap();
    let v6: SocketAddrV6 = "[::1]:20002".parse().unwrap();
    let next4: SocketAddrV4 = "127.0.0.1:20003".parse().unwrap();
    NameServices::global().unwrap().insert(
        DHTTP_BOOTSTRAP_AUTHORITY,
        [v4.into(), v6.into(), next4.into()]
            .into_iter()
            .map(EndpointAddr::direct),
    );
    dhttp::init().await.unwrap();
    assert_eq!(
        &*RootCerts::certificates().unwrap(),
        &[CertificateDer::from(DHTTP_ROOT_CA_DER)]
    );
    tokio::task::yield_now().await;
    let stun = Dock::global().topology().stun();
    assert_eq!(&*stun.stun_servers4(), &[v4, next4]);
    assert_eq!(&*stun.stun_servers6(), &[v6]);
}

#[test]
fn root_ca_is_embedded_at_build_time() {
    let expected = match option_env!("DHTTP_ROOT_CA_PEM") {
        Some(pem) if !pem.is_empty() => CertificateDer::from_pem_slice(pem.as_bytes()).unwrap(),
        _ => CertificateDer::from(include_bytes!("../root.der").as_slice()),
    };
    assert!(DHTTP_ROOT_CA_DER == expected.as_ref());
}

#[tokio::test]
async fn init_combines_embedded_and_system_roots() {
    // Isolate the process-wide store and change the environment after compilation.
    const RUNTIME_PEM: &str = "ignored at runtime";
    if env::var("DHTTP_ROOT_CA_PEM").as_deref() != Ok(RUNTIME_PEM) {
        let dir = tempfile::tempdir().unwrap();
        let ca = |name: &str| {
            let path = dir.path().join(name);
            support::credentials::generate(&path, &[]);
            fs::read_to_string(path.join("ca.crt")).unwrap()
        };
        let system = dir.path().join("system.pem");
        let first = ca("first");
        let second = ca("second");
        let invalid = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
        fs::write(&system, format!("{first}{second}{invalid}")).unwrap();
        let output = Command::new(env::current_exe().unwrap())
            .args(["--exact", "init_combines_embedded_and_system_roots"])
            .env("DHTTP_ROOT_CA_PEM", RUNTIME_PEM)
            .env("SSL_CERT_FILE", &system)
            .env_remove("SSL_CERT_DIR")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        return;
    }

    dhttp::init().await.unwrap();
    let roots = RootCerts::certificates().unwrap();
    assert_eq!(roots.len(), 3);
    assert!(roots.contains(&CertificateDer::from(DHTTP_ROOT_CA_DER)));
    let system = env::var_os("SSL_CERT_FILE").unwrap();
    for cert in CertificateDer::pem_file_iter(system).unwrap().take(2) {
        assert!(roots.contains(&cert.unwrap()));
    }
}
