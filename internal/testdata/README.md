# testdata

Deterministic test fixtures for the SPV verifier, so that test runs are
reproducible and CI does not depend on live network state.

[`genfixtures.go`](genfixtures.go) writes `genesis_test.json` and the
`headers_*.json` files from a fixed Ed25519 seed. Run it with `make fixtures`.

Do not commit its changes to the stored `headers_*.json` files without a reason.
They were made before headers had resource price fields. The generator now writes
these fields with the value 0; the hashes and signatures are the same. The stored
files check that version 1 headers without price fields still load.

The two folders have their own notes: [conformance](conformance/README.md) and
[verification context](verification-context/README.md).
