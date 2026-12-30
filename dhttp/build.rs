use std::{env, fs, path::PathBuf};

use rustls_pki_types::{
    CertificateDer,
    pem::{PemObject, SectionKind},
};

fn main() {
    println!("cargo::rerun-if-env-changed=DHTTP_ROOT_CA_PEM");
    println!("cargo::rerun-if-changed=root.der");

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
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out.join("root.der"), root).expect("failed to write DHTTP root certificate");
}
