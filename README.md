<p align="center">
  <a href="https://www.dhttp.net" title="DHttp home">
    <img src="https://media.dhttp.net/img/dhttp/dhttp-logo.svg" width="153" height="48" alt="DHttp">
  </a>
</p>
<h3 align="center">Clients can be servers; all endpoints are created equal.</h3>

<p align="center">
  <a href="https://crates.io/crates/dhttp"><img src="https://img.shields.io/crates/v/dhttp?label=crates.io" alt="Crates.io"></a>
  <a href="https://www.apache.org/licenses/LICENSE-2.0"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License"></a>
  <a href="https://docs.dhttp.net/en/docs/protocol/dhttp"><img src="https://img.shields.io/badge/docs-dhttp.net-ff9900.svg" alt="Documentation"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/rust-1.89%2B-dea584.svg" alt="Rust"></a>
</p>

HTTP has been the Internet's most widely used protocol for decades, powering the Web and reaching into nearly every corner of the digital world. Yet beneath that prosperity lies a deep structural flaw: HTTP created a hierarchy between clients and servers. Servers became the aristocracy—named, served by DNS, discoverable, and globally callable. Clients remained nameless subjects, continuously sending their data upward for servers to analyze and monetize. This architectural inequality has become the machinery that entrenches **technological feudalism** and perpetuates **data colonialism**.

DHttp is **Decentralized HTTP on QUIC and HTTP/3**. It extends HTTP: each endpoint is both a client and a server, and domain names extend beyond servers to every endpoint. **A name for every endpoint** seems so basic that we overlook its profound significance: it is the foundation of **Omniconnectivity**, enabling identification, discovery, invocation, authorization, and authentication—all through a simple name. **This is DHttp**—opening a new era of Omniconnectivity for the Internet of Agents.

## DHttp vs HTTP

| "Interconnected"? | HTTP | DHttp |
| --- | :---: | :---: |
| Client to server | ✓ | ✓ |
| Server to server | ✓ | ✓ |
| Client to client | ✗ | ✓ |
| Server to client | ✗ | ✓ |


> In HTTP, network listening is confined to the server side: servers can accept incoming connections, whereas clients lack this capability. Thus, HTTP provides only partial connectivity, leaving interconnection across the World Wide Web dependent on cloud-hosted infrastructure. DHttp, conversely, establishes client-server equivalence, treats all endpoints with endpoint equality, and achieves **Omniconnectivity** without depending on privileged endpoints such as traditional servers.

## How DHttp Extends HTTP

- **Client and Server in One** — Every client can also listen for incoming connections, and serve HTTP APIs. Each endpoint is both client and server; all endpoints are created equal.
- **Names extend to Clients** — DHttp makes domain names and PKI certificates available to every endpoint, not just servers. Every endpoint deserves a name.
- **EndpointAddress Record** — Every endpoint's network address can be resolved by name, including in private networks; the result is a set of EndpointAddress Records, not just an IP address.
- **Peer-to-Peer Communication** — Using DQuic to traverse NATs, striving to establish a direct peer-to-peer path—including across IPv4 and IPv6 networks—for every connection.
- **Volunteer Relay Network** — Any qualifying endpoint can voluntarily provide relay service for endpoints in private networks.

## DHttp Request Flow

<p align="center">
  <img src="https://media.dhttp.net/img/dhttp/dhttp-request-flow.jpg" alt="A named DHttp request from bob.lee to alice.smith">
</p>

> Bob.Lee makes an DHttp request to Alice.Smith. DDns resolves `alice.smith` to the EndpointAddress record, DQuic establishes the connection, and DHttp carries the request and response.
> Alice.Smith's endpoint resides on a private network and would otherwise be unreachable. With assistance from `3.66.134.55:20002`, it discovers its public address, `208.90.123.177:61901`, establishes a listener, and traverses NAT to form a direct peer-to-peer connection.

## Quick start

### Build this checkout

Keep `dhttp`, `dquic` and `h3x` in sibling directories. The workspace uses local
dquic 0.13 with shared QUIC endpoints and h3x 0.11 with native message extensions.
The integration tests use OpenSSL, temporary credentials and loopback UDP.

Set `DHTTP_BOOTSTRAP_URL` before building, including when using dhttp as a dependency.
The build embeds the STUN host and port in the binary.

```sh
export DHTTP_BOOTSTRAP_URL=https://bootstrap.genmeta.net:20002
cargo test --locked -p dhttp
```

### Rust client

Call `dhttp::init()` once on a Tokio runtime that stays alive until the process
exits. For anonymous requests, import `AsClient` and use
`dhttp::ArcH3Endpoint::anonymous().get(url).await?`. The local profile
`~/.dhttp/alice/ssl` contains `fullchain.crt`, `privkey.pem` (Unix mode `0400`)
and `stapling.ocsp`. Use `DHTTP_HOME` to change the profile root, or
`Endpoint::load_from_path(dir)` to infer the name from the profile directory.
Use `Endpoint::load_from_name_and_path("alice", dir)` when the directory has a different name.

```rust,no_run
use dhttp::{AsClient, Endpoint, Load, RemoteAuthority};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> dhttp::Result<()> {
    dhttp::init().await?;
    let alice = Endpoint::load("alice").await?;
    let (mut req, mut res) = alice.get("https://bob~/welcome").await?;
    let bob = res.extension::<RemoteAuthority>()?.unwrap();
    req.shutdown().await?;
    let mut text = String::new();
    res.read_to_string(&mut text).await?;
    println!("{} replied {text}", bob.name());
    Ok(())
}
```

A request and its response are independent h3x handles. Write, flush or
shut down the request to submit its headers. For a streaming POST, drive the
request writer and response reader concurrently. The writer's extension holds
the local sender and the reader's extension holds the authenticated remote
sender. Anonymous requests have neither identity extension.

### Rust listener

```rust,no_run
use dhttp::{AsServer, Endpoint, Load, Scope};
use tokio::io::AsyncWriteExt;

#[tokio::main]
async fn main() -> dhttp::Result<()> {
    dhttp::init().await?;
    let bob = Endpoint::load("bob").await?;
    bob.get("/welcome", |req, mut res| async move {
        let path = req.path()?;
        res.write_all(path.as_bytes()).await?;
        res.shutdown().await?;
        Ok(())
    })?;
    bob.listen(Scope::Internal).await?;
    std::future::pending().await
}
```

For each HTTP method, the longest matching path wins. A request for
`/a/b?q=1` tries `/a/b`, `/a/`, `/a`, then `/`. If none match, the server
returns 404. Register `/` separately for each method that needs a default handler.

Calling `listen(scopes)` keeps the endpoint's routes. To replace all routes
when starting or updating the listener, build a separate `Router` and pass it
to `serve`. Existing connections use the new routes on their next request.
Use `router.insert(method, path, handler)?` to specify the HTTP method directly.

```rust
let mut router = dhttp::Router::default();
router.get("/items", list_items)?;
router.post("/items", create_item)?;
router.put("/items", update_item)?;
bob.serve(Scope::Internal, router).await?;
```

Call `dhttp::ArcH3Endpoint::from(bob.clone()).dismiss()` to
stop listening and remove its registration and local pool. Existing connections
keep using their original endpoint's routes. After the same name is registered
again, new connections to it use the new routes. When both traits are in scope, use
`AsClient::get(&bob, url).await` and `AsServer::get(&bob, path, handler)`.

Listener scopes apply to inbound QUIC connections. A peer on a connection
you initiated with a local identity can call your routes even if you never
called `listen`. Check `req.extension::<RemoteAuthority>()?` in handlers that
require authorization.
Each local name has its own pool. Anonymous outbound traffic has a separate
pool, and anonymous inbound connections are never lent to callers.

The shared network tracks usable addresses with netwatcher. Dock handles
UDP reception, STUN and route registration. NameServices provides system
DNS, local mDNS and exact peer mappings. For public DHTTP names outside
the LAN, supply reachable mappings via `NameServices::insert`.

## Node.js and Python SDK

The native bindings follow the same endpoint model using each language's
standard request, response and asynchronous streaming conventions. The
bindings can be built from [api/](api/README.md); multi-platform npm/PyPI release
packaging remains pending.

These examples use an explicit peer address returned by the remote SDK's
`addresses()` function. Replace `192.168.1.10:51234` with that endpoint's actual
reachable address. Native SDK discovery also supports system DNS and local mDNS.

Node.js (22.17 or later):

```js
import { Endpoint, init } from "@genmeta/dhttp";

await init({ peers: { "alice.smith.dhttp.net": "192.168.1.10:51234" } });
const endpoint = await Endpoint.load("bob.lee~");
try {
  const response = await endpoint.fetch("https://alice.smith~/welcome");
  console.log(await response.text());
} finally {
  await endpoint.close();
}
```

Python (3.10 or later):

```python
import asyncio
import dhttpy

async def main():
    await dhttpy.init(peers={"alice.smith.dhttp.net": "192.168.1.10:51234"})
    async with await dhttpy.Endpoint.load("bob.lee~") as endpoint:
        async with endpoint.get("https://alice.smith~/welcome") as response:
            print(await response.text())

asyncio.run(main())
```

See the [SDK guide](api/README.md) for streaming uploads, handler services,
verified peer identities, cancellation and local build instructions.

## Platforms and verification

Rust CI checks Linux GNU/musl, macOS and Windows, plus iOS device/simulator and
four Android ABIs. Cross-compilation checks do not replace mobile device
validation. Android applications need `INTERNET` and `ACCESS_NETWORK_STATE`;
embedders that do not initialize `ndk-context` must call
`dhttp::set_android_context` before network initialization. DHTTP tracks
interface changes and retries failed UDP bindings and mDNS membership changes
automatically. Applications can resume without calling a network refresh API.

```sh
cargo test --locked --workspace --all-features -- --test-threads=1
cargo test --locked -p dhttp-api \
  --test quic_roundtrip -- --include-ignored --test-threads=1
```

The real QUIC tests generate temporary CA, identity and OCSP fixtures. CI also
runs the existing Node.js and Python integration tests and includes their
native execution in coverage reports.

See [CHANGELOG](CHANGELOG.md) for changes and [RELEASING](RELEASING.md) for crate
versions and tag-triggered publication.
