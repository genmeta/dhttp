use std::{fs, path::Path, process::Command};

/// Issue short-lived profiles under a private test CA, independent of the user's home.
pub fn generate(root: &Path, profiles: &[(&str, &str)]) {
    let openssl = |dir: &Path, args: &[&str]| {
        let output = Command::new(
            std::env::var_os("DHTTP_TEST_OPENSSL").unwrap_or_else(|| "openssl".into()),
        )
        .args(args)
        .current_dir(dir)
        .output()
        .expect("OpenSSL is required for the certificate fixture");
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    fs::create_dir_all(root).unwrap();
    openssl(
        root,
        &[
            "req",
            "-new",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=dhttp test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign,digitalSignature",
            "-keyout",
            "ca.key",
            "-out",
            "ca.crt",
        ],
    );
    for (n, (profile, name)) in profiles.iter().enumerate() {
        let ssl = root.join(profile).join("ssl");
        fs::create_dir_all(&ssl).unwrap();
        let ski = format!("{}:0:{:064x}", n + 1, n + 1)
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        fs::write(ssl.join("extensions"),format!("basicConstraints=CA:FALSE\nsubjectAltName=DNS:{name}\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=digitalSignature\nsubjectKeyIdentifier={ski}\n")).unwrap();
        openssl(
            &ssl,
            &[
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-subj",
                &format!("/CN={name}"),
                "-keyout",
                "privkey.pem",
                "-out",
                "request",
            ],
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(ssl.join("privkey.pem"), fs::Permissions::from_mode(0o400))
                .unwrap();
        }
        let serial = format!("{:02X}", n + 1);
        openssl(
            &ssl,
            &[
                "x509",
                "-req",
                "-in",
                "request",
                "-CA",
                "../../ca.crt",
                "-CAkey",
                "../../ca.key",
                "-set_serial",
                &format!("0x{serial}"),
                "-days",
                "1",
                "-extfile",
                "extensions",
                "-out",
                "fullchain.crt",
            ],
        );
        fs::write(
            ssl.join("index"),
            format!("V\t491231235959Z\t\t{serial}\tunknown\t/CN={name}\n"),
        )
        .unwrap();
        openssl(
            &ssl,
            &[
                "ocsp",
                "-index",
                "index",
                "-rsigner",
                "../../ca.crt",
                "-rkey",
                "../../ca.key",
                "-CA",
                "../../ca.crt",
                "-issuer",
                "../../ca.crt",
                "-cert",
                "fullchain.crt",
                "-ndays",
                "1",
                "-respout",
                "stapling.ocsp",
            ],
        );
    }
}
