//! Fetch, validate and atomically cache DHTTP identity OCSP staples.

use std::{io, io::Write, time::Duration};

use der::{Decode, oid::AssociatedOid};
use x509_ocsp::{BasicOcspResponse, OcspResponse, OcspResponseStatus};

use crate::{CertificateDer, Endpoint, home::IdentityProfile};

fn error(cause: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("OCSP: {cause}"))
}

/// Fetch a staple using the standard HTTPS trust anchors.
pub async fn fetch(certificates: &[CertificateDer<'_>]) -> io::Result<Vec<u8>> {
    fetch_with_roots(certificates, &[]).await
}

/// Fetch and validate a staple, adding any caller-supplied HTTPS trust anchors.
pub async fn fetch_with_roots(
    certificates: &[CertificateDer<'_>],
    extra_roots_der: &[&[u8]],
) -> io::Result<Vec<u8>> {
    use der::Encode;
    use sha1::{Digest, Sha1};
    use x509_parser::prelude::FromDer;
    let leaf = certificates
        .first()
        .ok_or_else(|| error("missing certificate"))?;
    let issuer = certificates
        .get(1)
        .ok_or_else(|| error("missing issuer certificate"))?;
    let (_, parsed) =
        x509_parser::certificate::X509Certificate::from_der(leaf.as_ref()).map_err(error)?;
    if !parsed.validity().is_valid() {
        return Err(error("certificate is outside its validity period"));
    }
    let url = parsed
        .extensions()
        .iter()
        .find_map(|extension| {
            let x509_parser::extensions::ParsedExtension::AuthorityInfoAccess(aia) =
                extension.parsed_extension()
            else {
                return None;
            };
            aia.accessdescs.iter().find_map(|access| {
                if access.access_method
                    != x509_parser::oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_OCSP
                {
                    return None;
                }
                match &access.access_location {
                    x509_parser::extensions::GeneralName::URI(uri) => Some((*uri).to_owned()),
                    _ => None,
                }
            })
        })
        .ok_or_else(|| error("certificate has no OCSP responder URI"))?;
    let leaf = x509_cert::Certificate::from_der(leaf.as_ref()).map_err(error)?;
    let issuer = x509_cert::Certificate::from_der(issuer.as_ref()).map_err(error)?;
    let request = x509_ocsp::OcspRequest {
        tbs_request: x509_ocsp::TbsRequest {
            request_list: vec![x509_ocsp::Request {
                req_cert: x509_ocsp::CertId {
                    hash_algorithm: x509_cert::spki::AlgorithmIdentifierOwned {
                        oid: der::oid::db::rfc5912::ID_SHA_1,
                        parameters: Some(der::asn1::Any::null()),
                    },
                    issuer_name_hash: der::asn1::OctetString::new(
                        Sha1::digest(issuer.tbs_certificate.subject.to_der().map_err(error)?)
                            .to_vec(),
                    )
                    .map_err(error)?,
                    issuer_key_hash: der::asn1::OctetString::new(
                        Sha1::digest(
                            issuer
                                .tbs_certificate
                                .subject_public_key_info
                                .subject_public_key
                                .raw_bytes(),
                        )
                        .to_vec(),
                    )
                    .map_err(error)?,
                    serial_number: leaf.tbs_certificate.serial_number,
                },
                single_request_extensions: None,
            }],
            ..Default::default()
        },
        optional_signature: None,
    }
    .to_der()
    .map_err(error)?;
    tokio::time::timeout(Duration::from_secs(15), async {
        let body = fetch_responder(&url, request, extra_roots_der).await?;
        qtls::validate_ocsp(&body, certificates, qtls::UnixTime::now()).map_err(error)?;
        Ok(body)
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "OCSP responder timed out after 15 seconds",
        )
    })?
}

async fn fetch_responder(
    url: &str,
    request: Vec<u8>,
    extra_roots_der: &[&[u8]],
) -> io::Result<Vec<u8>> {
    use std::sync::Arc;

    use bytes::Bytes;
    use http::{Request, Uri, header};
    use http_body_util::{BodyExt, Full, Limited};
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};

    async fn send(
        stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
        request: Request<Full<Bytes>>,
    ) -> io::Result<Vec<u8>> {
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(error)?;
        let connection = tokio::spawn(connection);
        let _cancel = scopeguard::guard(connection.abort_handle(), |task| task.abort());
        let response = sender.send_request(request).await.map_err(error)?;
        if !response.status().is_success() {
            return Err(error(format!("responder returned {}", response.status())));
        }
        let body = Limited::new(response.into_body(), 64 * 1024)
            .collect()
            .await
            .map_err(|cause| {
                if cause.is::<http_body_util::LengthLimitError>() {
                    error("response exceeds 64KiB")
                } else {
                    error(cause)
                }
            })?;
        Ok(body.to_bytes().to_vec())
    }

    let uri = url.parse::<Uri>().map_err(error)?;
    let authority = uri
        .authority()
        .filter(|value| !value.as_str().contains('@'))
        .ok_or_else(|| error("invalid responder authority"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| error("missing responder scheme"))?;
    let default_port = match scheme {
        "https" => 443,
        "http" => 80,
        _ => return Err(error("unsupported responder scheme")),
    };
    let host = authority.host().trim_matches(['[', ']']);
    let port = authority.port_u16().unwrap_or(default_port);
    let request = Request::post(uri.path_and_query().map_or("/", |part| part.as_str()))
        .header(header::HOST, authority.as_str())
        .header(header::CONTENT_TYPE, "application/ocsp-request")
        .header(header::ACCEPT, "application/ocsp-response")
        .body(Full::new(request.into()))
        .map_err(error)?;

    let stream = tokio::net::TcpStream::connect((host, port))
        .await
        .map_err(error)?;
    if scheme == "http" {
        return send(stream, request).await;
    }
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for root in extra_roots_der {
        roots.add(CertificateDer::from(*root)).map_err(error)?;
    }
    let config = ClientConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(error)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let name = qtls::ServerName::try_from(host.to_owned()).map_err(error)?;
    let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .map_err(error)?;
    send(stream, request).await
}

fn basic_response(staple: &[u8]) -> io::Result<BasicOcspResponse> {
    let response = OcspResponse::from_der(staple).map_err(error)?;
    if response.response_status != OcspResponseStatus::Successful {
        return Err(error("responder reported failure"));
    }
    let bytes = response
        .response_bytes
        .ok_or_else(|| error("missing response bytes"))?;
    if bytes.response_type != BasicOcspResponse::OID {
        return Err(error("unsupported OCSP response type"));
    }
    BasicOcspResponse::from_der(bytes.response.as_bytes()).map_err(error)
}

/// Validate the staple and return the leaf's nextUpdate as a duration since the UNIX epoch.
pub fn expiry(
    response: &[u8],
    certificates: &[CertificateDer<'_>],
    now: qtls::UnixTime,
) -> io::Result<Duration> {
    let leaf = certificates
        .first()
        .ok_or_else(|| error("missing certificate"))?;
    qtls::validate_ocsp(response, certificates, now).map_err(error)?;
    let leaf = x509_cert::Certificate::from_der(leaf.as_ref()).map_err(error)?;
    basic_response(response)?
        .tbs_response_data
        .responses
        .iter()
        .filter(|single| single.cert_id.serial_number == leaf.tbs_certificate.serial_number)
        .filter_map(|single| single.next_update)
        .map(|next_update| next_update.0.to_unix_duration())
        .min()
        .ok_or_else(|| error("missing certificate nextUpdate"))
}

/// Plan renewal at half of the shortest remaining response lifetime, bounded by max_delay.
pub fn next_refresh_delay(
    staple: &[u8],
    now_secs: u64,
    max_delay: Duration,
    retry_delay: Duration,
) -> Duration {
    let Ok(response) = basic_response(staple) else {
        return retry_delay;
    };
    response
        .tbs_response_data
        .responses
        .iter()
        .filter_map(|single| single.next_update)
        .map(|time| time.0.to_unix_duration().as_secs())
        .min()
        .map(|deadline| {
            Duration::from_secs(deadline.saturating_sub(now_secs) / 2)
                .max(Duration::from_secs(1))
                .min(max_delay)
        })
        .unwrap_or(max_delay)
}

/// Replace the on-disk staple after writing and syncing a private temporary file.
pub fn cache_atomic(profile: &IdentityProfile, response: &[u8]) -> io::Result<()> {
    let ssl = profile.ssl_dir();
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o600));
    }
    let mut cache = builder.tempfile_in(&ssl)?;
    cache.write_all(response)?;
    cache.as_file().sync_all()?;
    cache
        .persist(profile.ocsp_path())
        .map_err(|error| error.error)?;
    #[cfg(unix)]
    std::fs::File::open(ssl)?.sync_all()?;
    Ok(())
}

/// Renew a running endpoint's staple without changing its certificate chain.
pub async fn refresh_endpoint(
    profile: &IdentityProfile,
    endpoint: &Endpoint,
    extra_roots_der: &[&[u8]],
) -> io::Result<Endpoint> {
    let identity = endpoint
        .identity()
        .ok_or_else(|| error("anonymous endpoint has no identity"))?;
    if identity.name() != profile.name() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "OCSP: endpoint and profile identity names differ",
        ));
    }
    let key = profile.load_private_key().await?;
    let certs = identity.cert_chain();
    let response = fetch_with_roots(certs, extra_roots_der).await?;
    let replacement = profile
        .endpoint_with_credentials(certs.to_vec(), key, response.clone())
        .map_err(error)?;
    // Reject a rotated on-disk key before publishing the staple or the replacement.
    replacement.local_authority().map_err(error)?;
    cache_atomic(profile, &response)?;
    let replacement = replacement
        .identity()
        .ok_or_else(|| error("replacement has no identity"))?;
    endpoint.replace_identity(replacement).map_err(error)
}

#[cfg(test)]
#[path = "../tests/unit/ocsp.rs"]
mod tests;
