use der::{
    Encode,
    asn1::{BitString, GeneralizedTime, OctetString},
};
use qtls::PemObject;
use x509_ocsp::{CertId, CertStatus, ResponseData, SingleResponse};

use super::*;

fn staple(deadlines: &[Option<u64>]) -> Vec<u8> {
    let time = |seconds| {
        x509_ocsp::OcspGeneralizedTime(
            GeneralizedTime::from_unix_duration(Duration::from_secs(seconds)).unwrap(),
        )
    };
    let algorithm = x509_cert::spki::AlgorithmIdentifierOwned {
        oid: der::oid::db::rfc5912::ID_SHA_1,
        parameters: Some(der::asn1::Any::null()),
    };
    let response = BasicOcspResponse {
        tbs_response_data: ResponseData {
            version: Default::default(),
            responder_id: x509_ocsp::ResponderId::ByKey(OctetString::new(vec![0; 20]).unwrap()),
            produced_at: time(0),
            responses: deadlines
                .iter()
                .map(|deadline| SingleResponse {
                    cert_id: CertId {
                        hash_algorithm: algorithm.clone(),
                        issuer_name_hash: OctetString::new(vec![0; 20]).unwrap(),
                        issuer_key_hash: OctetString::new(vec![0; 20]).unwrap(),
                        serial_number: 1u8.into(),
                    },
                    cert_status: CertStatus::good(),
                    this_update: time(0),
                    next_update: deadline.map(time),
                    single_extensions: None,
                })
                .collect(),
            response_extensions: None,
        },
        signature_algorithm: algorithm,
        signature: BitString::from_bytes(&[0]).unwrap(),
        certs: None,
    };
    OcspResponse::successful(response)
        .unwrap()
        .to_der()
        .unwrap()
}

#[test]
fn renewal_uses_earliest_deadline_and_bounds() {
    let max = Duration::from_secs(1_000);
    let retry = Duration::from_secs(60);
    let response = staple(&[Some(10_000), Some(2_000)]);
    assert_eq!(
        next_refresh_delay(&response, 1_000, max, retry),
        Duration::from_secs(500)
    );
    assert_eq!(
        next_refresh_delay(&response, 1_998, max, retry),
        Duration::from_secs(1)
    );
    assert_eq!(
        next_refresh_delay(&response, 2_001, max, retry),
        Duration::from_secs(1)
    );
    assert_eq!(
        next_refresh_delay(&staple(&[Some(1_000_000)]), 0, max, retry),
        max
    );
    assert_eq!(next_refresh_delay(&staple(&[None]), 0, max, retry), max);
    assert_eq!(
        next_refresh_delay(&response, 2_001, Duration::ZERO, retry),
        Duration::ZERO
    );
    assert_eq!(next_refresh_delay(b"malformed", 0, max, retry), retry);
    assert_eq!(
        next_refresh_delay(&OcspResponse::try_later().to_der().unwrap(), 0, max, retry),
        retry,
    );
}

#[tokio::test]
async fn expiry_requires_a_current_staple_for_the_leaf() {
    let root = tempfile::tempdir().unwrap();
    crate::test_support::credentials::generate(
        root.path(),
        &[("alice", "alice.dhttp.net"), ("bob", "bob.dhttp.net")],
    );
    let alice = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    let bob = IdentityProfile::try_from(root.path().join("bob")).unwrap();
    let ca_pem = std::fs::read(root.path().join("ca.crt")).unwrap();
    let ca = CertificateDer::from_pem_slice(&ca_pem).unwrap();
    let chain = |mut certs: Vec<_>| {
        certs.push(ca.clone());
        certs
    };
    qtls::RootCerts::set([crate::DHTTP_ROOT_CA_DER.into()]).unwrap();
    let alice_certs = chain(alice.load_certificates().await.unwrap());
    let bob_certs = chain(bob.load_certificates().await.unwrap());
    let staple = alice.load_ocsp().await.unwrap();

    let now = qtls::UnixTime::now();
    let deadline = expiry(&staple, &alice_certs, now).unwrap();
    assert!(deadline.as_secs() > now.as_secs());
    assert_eq!(
        next_refresh_delay(&staple, now.as_secs(), Duration::MAX, Duration::ZERO),
        Duration::from_secs((deadline.as_secs() - now.as_secs()) / 2),
    );
    assert!(expiry(&staple, &bob_certs, now).is_err());
    assert!(
        expiry(
            &staple,
            &alice_certs,
            qtls::UnixTime::since_unix_epoch(deadline + Duration::from_secs(1))
        )
        .is_err()
    );
    assert!(expiry(b"malformed", &alice_certs, now).is_err());
}

#[test]
fn cache_is_replaced_atomically_with_a_private_file() {
    let root = tempfile::tempdir().unwrap();
    let profile = IdentityProfile::try_from(root.path().join("alice")).unwrap();
    std::fs::create_dir_all(profile.ssl_dir()).unwrap();
    std::fs::write(profile.ocsp_path(), b"old").unwrap();
    cache_atomic(&profile, b"replacement").unwrap();
    assert_eq!(std::fs::read(profile.ocsp_path()).unwrap(), b"replacement");
    assert_eq!(std::fs::read_dir(profile.ssl_dir()).unwrap().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(profile.ocsp_path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[tokio::test]
async fn responder_rejects_invalid_endpoints_and_oversized_responses() {
    use tokio::net::TcpListener;

    for (url, message) in [
        ("/ocsp", "invalid responder authority"),
        (
            "http://user@example.test/ocsp",
            "invalid responder authority",
        ),
        ("ftp://example.test/ocsp", "unsupported responder scheme"),
    ] {
        let error = fetch_responder(url, vec![1], &[]).await.unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
    }

    for (status, response, message) in [
        (
            "503 Service Unavailable",
            Vec::new(),
            "responder returned 503",
        ),
        ("200 OK", vec![0; 64 * 1024 + 1], "response exceeds 64KiB"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let serve = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            crate::test_ocsp_http::respond(socket, status, &response)
                .await
                .1
        });
        let error = fetch_responder(&format!("http://{address}/ocsp"), vec![1, 2], &[])
            .await
            .unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
        assert_eq!(serve.await.unwrap(), vec![1, 2]);
    }
}
