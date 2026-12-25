# Checkpoint derivation

`tools/derive-checkpoints` prepares mainnet checkpoint candidates for release
review. It does not update the embedded list or establish checkpoint provenance.

```sh
go run ./tools/derive-checkpoints \
  --peers https://peer-a.example,https://peer-b.example \
  --heights 1000000,5000000 \
  --timeout 60s
```

The tool requires at least two distinct configured endpoint strings and heights
after genesis. Invalid, repeated, or missing heights, duplicate endpoints,
nonpositive timeouts, and positional arguments fail before RPC. `--timeout`
covers the whole collection, including all heights; it is not renewed per peer
or per height. One request ends after 30 seconds. Environment endpoints may be
supplied through `ZENON_SPV_PEERS`, but help output does not print those values.

Invalid flag syntax emits only `derive-checkpoints: invalid command syntax` to
stderr and exits with status 1 before RPC. Supplied flag names and values are
omitted. Explicit `--help` and `-h` retain usage on stderr and status 1;
positional arguments retain their separate fixed refusal.

At each height the shared multi-peer client checks the exact requested height
and count, recomputes supported momentum hashes, and requires every configured
peer to return the same hash, public key, and signature. A failed or malformed
peer aborts collection; two healthy peers out of three are not unanimity.
The agreed header must have `chain_id=1` and a valid Ed25519 signature. Both
implemented layouts, v1 and v2, can be observed; this does not authenticate
their activation rules or prove that the signing key was an elected producer.

Success writes a sorted Go declaration to stdout only after all requested
heights pass. The output begins with comments recording the external trust
boundary and can be reviewed for use in `internal/verify/checkpoints.go`.
Collection failures emit no stdout; errors exit with status 1. A stdout write
failure also fails the command, but bytes may already have reached its reader.
Do not consume incomplete output. Shell redirection may truncate a destination
before the command starts; capture to a separate file and inspect success before
replacing a previous artifact.

Runtime diagnostics use anonymous peer labels and omit configured endpoint
credentials, paths, and query parameters. The emitted declaration contains
only heights, hashes, and fixed comments. Local output failures retain causes
for programmatic inspection without printing arbitrary cause text.

Peer agreement cannot establish operator independence, network identity,
canonical history, or finality. A fully consistent fabricated chain signed by
the same claimed key can pass these observation checks. Independently justify
the endpoints, network, selected history, and distribution channel before using
a candidate as an embedded trust input.

On 25 December 2026, seven seed nodes from the source of go-zenon v0.0.10 returned the
momentums 1,000,000, 5,000,000, 10,000,000 and 13,000,000 over the peer-to-peer network.
Their hashes were the embedded ones. We do not know who operates these nodes, so this
confirms the list but does not replace the trust in the release.

## After adding a checkpoint

- Every recorded context fingerprint for mainnet changes, because it covers the list of
  checkpoints.
- Renew the documented list of [known
  producers](producer-set-verification.md#11-known-producers). Make it from the 4,096
  momentums up to the new checkpoint, with nodes of at least two operators. Put the range,
  the number of producers and the `schedule_hash` into that section and into
  [accept payments](accept-payments.md#prepare). Existing lists keep working.

`TestDocumentedProducerList` fails until both pages name a list that ends at the newest
checkpoint.
