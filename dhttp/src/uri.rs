use dhttp_identity::{
    certificate::OwnerHash, identity::extract_dhttp_subject_key_identifier, name::DhttpName,
};

use crate::{Error, Result};

/// Expand a short identity name or trailing tilde into its canonical `.dhttp.net` name.
pub fn normalize_name(input: &str) -> Option<String> {
    let input = input.trim().to_ascii_lowercase();
    if input.contains('_') {
        return None;
    }
    DhttpName::try_from(input)
        .ok()
        .map(|name| name.as_full().to_owned())
}

/// Expand DHTTP shorthand (`~` / `name~`) in the URI authority.
pub fn expand_uri(base: Option<&str>, uri: http::Uri) -> Result<http::Uri> {
    let base = match base {
        Some(name) => Some(
            DhttpName::try_from(name.trim().to_ascii_lowercase())
                .map_err(|error| Error::InvalidRequest(error.to_string()))?,
        ),
        None => None,
    };
    DhttpName::expand_uri_with_base(base.as_ref(), uri)
        .map_err(|error| Error::InvalidRequest(error.to_string()))
}

/// Expand DHTTP shorthand and derive the remote dial target (`host` or `host:port`).
pub(crate) fn resolve_request_uri(
    local_name: Option<&str>,
    uri: http::Uri,
) -> Result<(http::Uri, String)> {
    let base = local_name.filter(|name| name.ends_with(DhttpName::SUFFIX));
    let uri = expand_uri(base, uri)?;
    if let Some(scheme) = uri.scheme_str()
        && !matches!(scheme, "https" | "http" | "dhttp" | "wss" | "ws")
    {
        return Err(Error::InvalidRequest("unsupported URI scheme".into()));
    }
    let host = uri
        .host()
        .ok_or_else(|| Error::InvalidRequest("URI has no remote authority".into()))?;
    if host.contains('_')
        || !matches!(
            qtls::ServerName::try_from(host),
            Ok(qtls::ServerName::DnsName(_))
        )
    {
        return Err(Error::InvalidRequest(format!("invalid host: {host}")));
    }
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if host.ends_with(DhttpName::SUFFIX) {
        // DHTTP `:sequence` stays in the URI; transport port comes from endpoint records.
        return Ok((uri, host));
    }
    let authority = uri.authority().expect("a URI host has an authority");
    let target = authority.as_str().rsplit('@').next().unwrap();
    let remote = match target.rsplit_once(':') {
        Some((_, port)) => {
            let port = port
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| Error::InvalidRequest("URI port must be 1..=65535".into()))?;
            format!("{host}:{port}")
        }
        None => host,
    };
    Ok((uri, remote))
}

pub(crate) fn verify_owner_hash(
    remote: Option<&qtls::RemoteAuthority>,
    expected: &OwnerHash,
) -> Result<()> {
    let peer = remote.ok_or(Error::RemoteIdentityChanged)?;
    let ski = extract_dhttp_subject_key_identifier(peer.certificates())
        .map_err(|_| Error::RemoteIdentityChanged)?;
    (ski.owner_hash() == expected)
        .then_some(())
        .ok_or(Error::RemoteIdentityChanged)
}

#[cfg(test)]
#[path = "../tests/unit/uri.rs"]
mod tests;
