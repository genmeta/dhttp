# Changelog

## [0.8.0] - 2026-12-10

### Changed

- Use the DQUIC 0.9.2 transport family and H3X 0.8.1 shared dial results.
- Expose identity home and OCSP support through the optional `home` feature.
- Refresh configured interface bindings without dropping unrelated listeners.

### Fixed

- Serve legacy peers on reverse streams when the local listener authorizes the
  connection paths and preserve typed errors shared across waiters.

## [0.7.1] - 2026-10-14

### Fixed

- Set DHTTP client and server QUIC idle timeouts to five minutes, allowing silent long-running handlers to finish without extra heartbeat requests. Both peers must adopt the setting; QUIC still negotiates the shorter advertised timeout.
- Standardize the identity OCSP cache at `ssl/stapling.ocsp` for dhttp-home, Endpoint loads and SDK reloads; update credential fixtures and transport tests to use the same path.
- Stop reading the old `ssl/ocsp.der` cache. Offline deployments must prepare a valid staple at the new path before loading an identity; online OCSP preparation validates or refreshes the new cache.

### Release versions

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `dhttp` | 0.7.0 | 0.7.1 |
| `dhttp-home` | 0.6.0 | 0.6.1 |
| `@genmeta/dhttp / dhttpy` | 0.7.0 | 0.7.1 |

`dhttp-access` remains 0.5.0 and `dhttp-log` remains 0.2.0.
The SDK bridge version is aligned; multi-platform npm/PyPI publishing remains separate.

## [0.7.0] - 2026-10-12

### Changed

- Migrate to independent named Endpoints, anonymous requests and shared QUIC networking.
- Use native HTTP/3 streams, standard bodies, streaming uploads and request trailers.
- Maintain interface bindings and NAT mappings, and evict unusable H3 connections.
- Restore Node.js and Python SDKs; retire the dhttp-identity workspace package.
- Update identity-home, access and log crates for the new API.

### Release versions

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `dhttp` | 0.6.2 | 0.7.0 |
| `dhttp-home` | 0.5.0 | 0.6.0 |
| `dhttp-access` | 0.4.2 | 0.5.0 |
| `dhttp-log` | 0.1.0 | 0.2.0 |
| `@genmeta/dhttp / dhttpy` | 0.6.2 | 0.7.0 |


## [0.6.2] - 2026-08-19

### Fixed

- Preserve access-rule priority during deduplication, upgrades, and repeated
  rule application.
- Align the production DHTTP bootstrap constants with `dyns`.

### Dependencies

- Release manifests target `dyns` v0.7.2 from crates.io, with `dquic` v0.7.1
  and `h3x` v0.6.1 unchanged.

### Packages

- `dhttp` and `dhttp-api` Rust crates, plus `dhttpy`: v0.6.2
- `dhttp-access`: v0.4.2
- `@genmeta/dhttp`: v0.6.2

## [0.6.1] - 2026-08-11

### Fixed

- Share network-owned mDNS resources across endpoint identities instead of
  opening duplicate multicast bindings.
- Forward service names and address-family constraints through the latest DNS
  lookup contract.

### Dependencies

- Release manifests target `dquic` v0.7.1, `dyns` v0.7.1, and `h3x` v0.6.1.

### Packages

- `dhttp` and `dhttp-api` Rust crates, plus `dhttpy`: v0.6.1
- `dhttp-access`: v0.4.1
- `@genmeta/dhttp`: v0.6.1
