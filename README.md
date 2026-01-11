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

Run `cargo test --locked` to test the crate. The certificates in
`tests/fixtures` come from the
[Linkerd proxy test fixtures](https://github.com/linkerd/linkerd2-proxy/tree/e21d4a50f5ed4e42ecea88afc81640c12d45bd3b/linkerd/tls/test-util/src/testdata).
