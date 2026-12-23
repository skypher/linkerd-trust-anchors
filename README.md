# Linkerd trust-anchor pinning

Check Linkerd's trust bundle against an allowlist of certificate fingerprints
before starting the proxy.

## Check a bundle

Build with `cargo build --locked` (AWS-LC requires a C toolchain). Generate pins
from roots you already trust, then check the bundle you plan to deploy.

```sh
tool=target/debug/linkerd-trust-anchors
pins=$("$tool" inspect trusted-roots.pem)
"$tool" inspect --pins "$pins" --json deployed-roots.pem
```

By default, `inspect` prints comma-separated `sha256:` pins. Pass `-` to read
PEM from stdin. Pins hash the full DER certificate, so a reissued root needs a
new pin even if it keeps the same key.

## Check at proxy startup

On Unix, use `run` with the `tool` and `pins` from above.

```sh
export LINKERD2_PROXY_IDENTITY_TRUST_ANCHORS="$(cat deployed-roots.pem)"
export LINKERD2_PROXY_IDENTITY_TRUST_ANCHOR_SHA256_PINS="$pins"

"$tool" run -- /path/to/linkerd2-proxy
```

Keep the allowlist in a separate trusted configuration source from the bundle.
`run` starts the proxy only if the bundle contains certificates, each matches a
pin, and Rustls can load them. Use `"$tool" inspect --env` to check the same
settings without starting the proxy.

When rotating a root, add the new pin and roll out a bundle with both roots to
the proxies before switching the mesh issuer. Once no live identities depend
on the old root, remove it and its pin, then roll the proxies again.

## Using it from Rust

Pass PEM bytes and an optional `PinSet` to `linkerd_trust_anchors::inspect` for
a report or to `linkerd_trust_anchors::load` to also get a Rustls trust store.

Run `cargo test --locked` to test the crate. The certificates in
`tests/fixtures` come from the
[Linkerd proxy test fixtures](https://github.com/linkerd/linkerd2-proxy/tree/e21d4a50f5ed4e42ecea88afc81640c12d45bd3b/linkerd/tls/test-util/src/testdata).

## Author

Leslie Polzer, freelance IT security consultant: [it-security-freelancer.de](https://it-security-freelancer.de/) (German)
