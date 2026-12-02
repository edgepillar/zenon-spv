# Native Go API

Import `github.com/edgepillar/zenon-spv` as `spv` with Go 1.25 or later.
Pin the source revision you reviewed. The facade provides offline native
v1/v2 header and account-block inclusion verification.

## Select trust inputs

Pass the independently selected chain ID, anchor height and 32-byte anchor
hash to `NewVerifiedState`. Provide `ProtocolProfileJSON` for v2 using the
same [anchor-bound activation profile](header-versions.md) as the CLI.
`ProducerScheduleJSON` makes authorization under a finite, operator-attested
schedule mandatory. Select these inputs independently of evidence providers.
With the profile omitted, header verification supports v1. With the schedule
omitted, signature checks do not establish producer eligibility.

`Policy.W` defaults to six accepted successor headers. `Policy.RetainHeaders`
defaults to W+1. Explicit capacity K must satisfy W < K ≤ 4096.
[Native resource bounds](resource-bound-measurements.md) apply to every bundle.

## Verify and consume

1. Pass a [wire version 1 JSON bundle](verification-contract.md) with only
   headers to `Extend`. Use the returned state after `ACCEPT`.
2. Pass a proof-only bundle to `VerifyCommitment`, `VerifyCommitments`, or
   `VerifySegment`. Both bundle types carry the configured chain ID and
   anchor hash as `claimed_genesis`. Single commitment and segment calls use
   zero-based indices. When collecting with `fetch-bundle --proof-only`,
   pass `--genesis-config anchor.json` using the same independently selected
   anchor as the verifier. The collector checks the configured chain ID and
   any fetched momentum at the anchor height. The verifier checks the
   proof against its retained headers.
3. For an accepted inclusion, compare the result's account address, block
   height and block hash with the independently selected request. The
   result also identifies the committing momentum by height and hash.
   Read `Proven`, `NotProven` and `TrustAssumptions` for that result. Use
   typed labels such as `spv.GuaranteeContentInclusion` and
   `spv.TrustConfiguredAnchor` to check them. Batch and segment proof
   claims are on the per-item results. Exported labels name possible
   guarantees and assumptions, and only `Proven` identifies the guarantees
   established by that result.

A Go error signals a malformed bundle or an API or I/O error. `REFUSED`
covers missing, pruned, insufficient-depth, unsupported or oversized
evidence. `REJECT` reports invalid or contradictory evidence. A batch or
segment reports the worst outcome while keeping item results in input
order. Extending after any failure can start again from the original
state. Retained header lookup alone makes no claim about depth or freshness.

## Persist and resume

`Save` writes the existing native checkpoint format atomically to an explicit
local path. Coordinate exclusive writes to each path. A durability error
after rename can leave new bytes visible. Keep the previous in-memory state
and handle the error before consuming the new checkpoint.

Use `spv.ContextFingerprint(anchor, opts)` to compute the same settings
fingerprint as `zenon-spv inspect-config --json`. Build `opts` from the anchor,
window policy, profile and schedule you selected independently of the
checkpoint. Leave `ExpectedContext` nil when deriving a pin. When supplied,
the helper checks that it matches the settings. Review the [context
fingerprint](verification-context.md) before pinning it.

Set `opts.ExpectedContext` to that reviewed pin before calling
`spv.LoadTrustedState(path, anchor, opts)`. The same pin can also be
checked by `spv.NewVerifiedState` before the first extension. The checkpoint
must already exist. Protect its provenance and storage, including trust
in evicted ancestry. Matching the settings pin and revalidating the
retained window cannot authenticate the file's history.

## Run the example offline

```bash
go run ./examples/verify-bundle
```

The example imports only the public facade and the standard library. Its
embedded headers and content come from the
[delayed inclusion conformance fixture](delayed-inclusion.md) at heights
5001–5017, with v2 from 5009. The example sets a reviewed
`ExpectedContext` before extending the header window. It selects that pin
and the expected account block and momentum identities independently of
the input bundles.
The fixture demonstrates native inclusion under its specified profile.
Canonicality, consensus finality, network activation, and state values
remain outside this example's claims.
