# Linkerd trust-anchor pinning

Check PEM trust bundles against trusted certificate fingerprints.

Run `cargo test --locked` to test the crate. The certificates in
`tests/fixtures` come from the
[Linkerd proxy test fixtures](https://github.com/linkerd/linkerd2-proxy/tree/e21d4a50f5ed4e42ecea88afc81640c12d45bd3b/linkerd/tls/test-util/src/testdata).
