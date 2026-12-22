# Native Go API

Import `github.com/edgepillar/zenon-spv` as `spv` with Go 1.25 or later.
Pin the source revision you reviewed. The
[`v0.1.0-rc2`](https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc2)
pre-release tag pins `a834515`:
`go get github.com/edgepillar/zenon-spv@v0.1.0-rc2`. The facade provides offline
native v1/v2 header and account-block inclusion verification.
`spv.ParseGenesisConfigJSON`, `Result.Block`, `AccountBlock` and the
`BlockType` constants were added on `main` after that tag. They are not in
`v0.1.0-rc2`, so pin a later reviewed revision to use them.

## Select trust inputs

Pass the independently selected chain ID, anchor height and 32-byte anchor
hash to `NewVerifiedState`. To reuse the anchor file that the CLI reads with
`--genesis-config`, pass its bytes to `spv.ParseGenesisConfigJSON`, added
after rc2. It applies the CLI's strict format and 16 KiB bound and does not
authenticate the file.
Provide `ProtocolProfileJSON` for v2 using the same [anchor-bound activation
profile](header-versions.md) as the CLI.
`ProducerScheduleJSON` makes authorization under a finite, operator-attested
schedule mandatory. Select these inputs independently of evidence providers.
With the profile omitted, header verification supports v1. With the schedule
omitted, signature checks do not establish producer eligibility.

To try the API on live data first, make the three files with the operator
guide's [trial inputs](operator-pilot.md#trial-inputs-from-public-nodes). Pass
`anchor.json` to `spv.ParseGenesisConfigJSON`, and use `activation.json` and
`producers.json` as `ProtocolProfileJSON` and `ProducerScheduleJSON`.

`Policy.W` defaults to six accepted successor headers. `Policy.RetainHeaders`
defaults to W+1. Explicit capacity K must satisfy W < K ≤ 4096. With the default
only the momentum exactly W below the tip can be checked, so select a larger K to
check blocks of different ages. An older block otherwise returns `REFUSED` with
`ReasonHeightOutOfWindow`.
[Native resource bounds](resource-bound-measurements.md) apply to every bundle.

## Verify and consume

1. Pass a [wire version 1 JSON bundle](verification-contract.md) with only
   headers to `Extend`. Use the returned state after `ACCEPT`. The first
   header must link to the current tip. After the extension the window must
   hold at least `W` headers, so the first bundle from a new anchor needs at
   least `W`. A smaller one returns `REFUSED` with `ReasonWindowNotMet`, and
   its headers are not kept. Reopening with a larger `W` has the same effect
   until one bundle fills the window. When collecting with `fetch-bundle`,
   pass `--genesis-config anchor.json` with the verifier's anchor so the
   bundle claims it; see [headers for a resumed
   state](fetch-bundle.md#headers-for-a-resumed-state).
2. Pass a proof-only bundle to `VerifyCommitment`, `VerifyCommitments`, or
   `VerifySegment`. Both bundle types carry the configured chain ID and
   anchor hash as `claimed_genesis`. Single commitment and segment calls use
   zero-based indices. When collecting with `fetch-bundle --proof-only`,
   pass `--genesis-config anchor.json` using the same independently selected
   anchor as the verifier. The collector checks the configured chain ID and
   any fetched momentum at the anchor height, and refuses a range that ends
   at or below the anchor height. The verifier checks the proof against its
   retained headers.
3. For an accepted inclusion, compare the result's account address, block
   height and block hash with the independently selected request. The
   result also identifies the committing momentum by height and hash.
   Read `Proven`, `NotProven` and `TrustAssumptions` for that result. Use
   typed labels such as `spv.GuaranteeContentInclusion` and
   `spv.TrustConfiguredAnchor` to check them. Batch and segment proof
   claims are on the per-item results. Exported labels name possible
   guarantees and assumptions, and only `Proven` identifies the guarantees
   established by that result.
   Addresses, hashes and token standards are raw byte arrays. With go-zenon's
   `common/types` package, `types.Address(result.TargetAddress).String()` gives
   the `z1` form, and `types.Hash` and `types.ZenonTokenStandard` convert the
   same way.
4. After rc2, an accepted `VerifySegment` item also carries the block's type,
   recipient, amount, token standard, consumed send hash and data hash in
   `Block`. The verifier recomputed the block hash from these values, so read
   them here instead of parsing the bundle again. A second parser can read
   different values from the same bytes, for example with repeated or
   differently cased keys. The fields describe the block alone. A send does
   not show that it was received, and the bundle does not carry the data
   behind `DataHash`. Commitment results carry no `Block`.

A Go error signals a malformed bundle or an API or I/O error. `REFUSED`
covers missing, pruned, insufficient-depth, unsupported or oversized
evidence. `REJECT` reports invalid or contradictory evidence. The
[reason codes](verification-reports.md#reason-codes) explain each `Reason`. A batch or
segment reports the worst outcome while keeping item results in input
order. Extending after any failure can start again from the original
state. Retained header lookup alone makes no claim about depth or freshness.

## Persist and resume

`Save` writes the existing native checkpoint format atomically to an explicit
local path. Coordinate exclusive writes to each path. `Save` does not take the
[writer lock](state-writer-locks.md) that `zenon-spv` holds on
`<path>.lock`, and that lock's package cannot be imported from another
module. Give the application its own checkpoint path instead of saving to one
that a running `zenon-spv` writer uses. A durability error
after rename can leave new bytes visible. Keep the previous in-memory state
and handle the error before consuming the new checkpoint. Do not store a
`VerifiedState` with `encoding/json`: after rc2 that returns an error, and in
`v0.1.0-rc2` it writes an empty object without one.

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

Use `state.ContextFingerprint()` to read the settings fingerprint from an
initialized, extended, or reopened state. Compare it with the independently
selected pin when handing a state to another consumer. This method returns
`ok == false` for the zero state. Authentication of the checkpoint and its
evicted history remains the caller's responsibility.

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

## Replay a header archive in batches

The [header archive example](../examples/verify-header-archive/main.go) uses
W=6 and K=32. It reads a header-only `fetch-bundle` JSON file in collector field
order, with limits of 100,000 headers, 64 MiB per archive, and 4 KiB per header.
It extends the state in batches of up to 1,024 headers and checks signatures
under the selected anchor and profile. Producer eligibility is outside this
example.

Run the checked-in demonstration from the repository root in a private work
area. Choose an unused checkpoint path and coordinate exclusive access to it.

```bash
go run ./examples/verify-header-archive \
  examples/verify-header-archive/testdata/selection.json \
  examples/verify-bundle/testdata/profile.json \
  examples/verify-bundle/testdata/headers.json \
  checkpoint.json
```

For your archive, select the anchor, expected tip and archive SHA-256 and byte
count independently. Use `inspect-config --window low --retain-headers 32`
with the same anchor and profile to check the expected context. The example
validates the selected archive and final tip before writing a checkpoint.
Reopen it with the same policy and [context pin](#persist-and-resume).
