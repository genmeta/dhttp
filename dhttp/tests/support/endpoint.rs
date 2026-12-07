use std::{fs, path::Path, process::Command, sync::Arc};

use qtls::{CertificateDer, PemObject, PrivateKeyDer};

/// Load an identity directory (`ssl/{fullchain.crt,privkey.pem,stapling.ocsp}`) for tests.
#[allow(dead_code)]
pub fn load_identity(path: &Path, name: &str) -> Arc<qbase::endpoint::Endpoint> {
    let ssl = path.join("ssl");
    let cert = fs::read(ssl.join("fullchain.crt")).unwrap();
    let chain = CertificateDer::pem_slice_iter(&cert)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = fs::read(ssl.join("privkey.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_slice(&key).unwrap();
    let ocsp = fs::read(ssl.join("stapling.ocsp")).unwrap();
    qbase::endpoint::Endpoint::new(name, chain, key, ocsp).unwrap()
}

/// Generate a self-signed in-memory identity for tests without TLS handshakes.
#[allow(dead_code)]
pub fn self_signed(name: &str) -> Arc<qbase::endpoint::Endpoint> {
    let dir = std::env::temp_dir().join(format!(
        "dhttp-self-signed-{}-{}-{}",
        std::process::id(),
        name.replace('.', "_"),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("key.pem");
    let cert_path = dir.join("cert.pem");
    let executable = std::env::var_os("DHTTP_TEST_OPENSSL").unwrap_or_else(|| "openssl".into());
    let output = Command::new(executable)
        .args([
            "req",
            "-x509",
            "-sha256",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            key_path.to_str().unwrap(),
            "-out",
            cert_path.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            &format!("/CN={name}"),
        ])
        .output()
        .expect("tests require OpenSSL");
    assert!(
        output.status.success(),
        "openssl req failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cert = fs::read(&cert_path).unwrap();
    let chain = CertificateDer::pem_slice_iter(&cert)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(&fs::read(&key_path).unwrap()).unwrap();
    let _ = fs::remove_dir_all(&dir);
    qbase::endpoint::Endpoint::new(name, chain, key, b"test-ocsp".to_vec()).unwrap()
}
