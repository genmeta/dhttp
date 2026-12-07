# Releasing DHTTP

The Cargo workspace contains the publishable `dhttp` crate and the private
`dhttp-api` bridge. The Node.js and Python packages build the bridge separately.
The published 0.7.1 release is the compatibility baseline. Select a new minor
version for the next Rust release because the access/log feature re-exports,
home management, and online identity loader have been removed.

Before tagging, run the existing formatting, Clippy, workspace tests, platform
checks and crates.io dry run. Run the authenticated UDP tests with OpenSSL, then
run the native Node.js and Python tests. The SDK guide contains the fixture
and native build commands.

Validate Android with the intended qudp release and check the iOS targets
before updating libc beyond 0.2.189 with the current nix dependency. Verify
OCSP must-staple is enabled in both the CLI/application and library graphs.

Commit a lockfile that builds from a fresh checkout. Validate that package
metadata and the tag agree and that release dependencies are available to
consumers. The tag workflow publishes `dhttp`; the language bindings use their
own packaging processes. Previously published home, access and log crates
remain available at their existing versions.
