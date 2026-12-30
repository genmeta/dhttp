use std::{env, fs, path::PathBuf};

use http::uri::Authority;
use rustls_pki_types::{
    CertificateDer,
    pem::{PemObject, SectionKind},
};

fn main() {
    println!("cargo::rerun-if-env-changed=DHTTP_BOOTSTRAP_URL");
    println!("cargo::rerun-if-env-changed=DHTTP_ROOT_CA_PEM");
    println!("cargo::rerun-if-changed=root.der");

    let url = env::var("DHTTP_BOOTSTRAP_URL")
        .expect("set DHTTP_BOOTSTRAP_URL to https://host:port before building dhttp");
    let url = url.trim();
    let authority = url
        .strip_suffix('/')
        .unwrap_or(url)
        .strip_prefix("https://")
        .and_then(|s| s.parse::<Authority>().ok())
        .filter(|a| {
            !a.as_str().contains('@') && !a.host().is_empty() && matches!(a.port_u16(), Some(1..))
        })
        .expect("DHTTP_BOOTSTRAP_URL must have the form https://host:port");
    println!("cargo::rustc-env=DHTTP_BOOTSTRAP_AUTHORITY={authority}");

    let root = match env::var_os("DHTTP_ROOT_CA_PEM") {
        Some(pem) if !pem.is_empty() => {
            let mut items = <(SectionKind, Vec<u8>)>::pem_slice_iter(pem.as_encoded_bytes());
            match (items.next(), items.next()) {
                (Some(Ok((SectionKind::Certificate, der))), None) => CertificateDer::from(der),
                _ => panic!("DHTTP_ROOT_CA_PEM must contain exactly one PEM certificate"),
            }
        }
        _ => CertificateDer::from(include_bytes!("root.der").as_slice()),
    };
    webpki::anchor_from_trusted_cert(&root).expect("invalid DHTTP root CA certificate");

    let der_path = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("root.der");
    fs::write(&der_path, root).expect("failed to write DHTTP root certificate");
    println!(
        "cargo::rustc-env=DHTTP_ROOT_CA_DER_PATH={}",
        der_path.display()
    );
}
