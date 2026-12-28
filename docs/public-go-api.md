# Native Go API

Import `github.com/edgepillar/zenon-spv` as `spv` with Go 1.25 or later. The
package verifies native v1/v2 headers and account-block inclusion offline. It has
no network code: [`fetch-bundle`](fetch-bundle.md) or a program of your own
collects the evidence as a [JSON bundle](fetch-bundle.md#bundle-format).

Pin the source revision you reviewed. The
[`v0.1.0-rc4`](https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc4)
pre-release tag pins `24de9aa`:
`go get github.com/edgepillar/zenon-spv@v0.1.0-rc4`. `v0.1.0-rc2` and `v0.1.0-rc1` lack
`VerifyAccountBlock`, `KnownProducersJSON`, `TimeAtHeight`, `Result.Block`,
`AccountBlock`, the `BlockType` and `Reason` constants, `ParseGenesisConfigJSON`, and the
functions that read and write addresses and token standards as text.

## Check a payment

[Accept payments](accept-payments.md) is the complete guide, with a program in Python. It
also covers how to find incoming payments, connect them with orders and count each one
once. This section shows how a Go program checks one payment. The
[package example](../example_test.go) does all of it with recorded data.

A payment is a send block in the payer's account chain. The payer's address and the
height of the block in that chain identify it. With live data there are four steps.

**1. Follow the chain.** The state must contain the momentum that confirmed the payment
and `W` momentums after it. Open the state file of a running [`zenon-spv
watch`](#open-the-state-of-watch), or [collect
headers](fetch-bundle.md#headers-for-a-resumed-state) and pass them to `Extend`. Set
`RetainHeaders` to 4096, so that the state reaches back at least eleven hours. With the
default only one momentum can be checked.

Without more, whoever supplies the headers can make up momentums, with payments in them.
With [known producers](producer-set-verification.md#11-known-producers) this takes the keys
of at least ten real producers. Make their list `known-producers.json`
[once](accept-payments.md#prepare). Pass its bytes as `KnownProducersJSON`, together with
`MinKnownProducers: 10`, when you create or open the state. A payment is then refused until
ten producers of the list have signed its momentum or a later one. Always set both fields.
If the list is missing, for example because the program ignored an error of `os.ReadFile`,
the number alone gives an error. Without both, nothing is checked.

**2. Find the payment.** [A node lists](accept-payments.md#how-it-works) the payments to
an address. Each entry has the payer's `address`, the `height` and the `hash` of the
block, and the momentum in `confirmationDetail.momentumHeight`. For a known hash,
`ledger.getAccountBlockByHash` returns the same fields, and `confirmationDetail` is
null until a momentum confirms the block. Then also compare the hash with `TargetHash`
at the end. Ask several nodes, because one of them can leave out a payment, and check every
entry that any of them names. A wrong entry only makes the check fail. The list is not in the
order of time, and it [leaves out
payments](accept-payments.md#when-a-payment-does-not-arrive) when more than 500 wait. Its
field `more` is then `true`.

**3. Collect the evidence** for this block:

```sh
fetch-bundle --peers "$PEERS" --genesis-config anchor.json --proof-only \
  --height "$MOMENTUM" --count 1 --segments "$ADDR:$HEIGHT" --out payment.json
```

**4. Check it,** and compare the block with the payment you expect:

```go
result, err := state.VerifyAccountBlock(evidence, payer, height)
if err != nil {
	return err
}
if result.Outcome != spv.OutcomeAccept {
	return fmt.Errorf("not confirmed: %s: %s", result.Reason, result.Message)
}
payment := result.Block
if payment.BlockType != spv.BlockTypeUserSend || payment.ToAddress != me ||
	payment.TokenStandard != znn || payment.Amount.Cmp(price) < 0 {
	return errors.New("this block is not the expected payment")
}
```

`ACCEPT` alone says that this block is in the chain you follow, not that it pays you.
`VerifyAccountBlock` refuses evidence for any other block, but only your program knows
the expected payment:

- Compare the token standard, not a name, because token names are not unique. ZNN is
  `zts1znnxxxxxxxxxxxxx9z4ulx` and QSR is `zts1qsrxxxxxxxxxxxxxmrhjll`.
- `Amount` is in base units. ZNN and QSR have 8 decimals, so 1 ZNN is 100,000,000.
- An embedded contract pays with `spv.BlockTypeContractSend`, for example a reward. Such
  a block has no signature, so `SIGNATURE_AUTHENTICITY` is not proven for it. Some of these
  payments [cannot be checked](contract-batches.md#sends-that-no-momentum-names).
- Remember the `TargetHash` of every payment you have credited. The same evidence is
  accepted again the next time.
- `state.TimeAtHeight(result.MomentumHeight)` tells when the payment was confirmed, in UTC.
- Ignore a payment that is older than the order. Compare `result.MomentumHeight` with the
  height of `state.Tip()` at the time of the order. This also works with a wrong clock.

When a payment is not confirmed, `Reason` says what is missing. The package has a
constant for each name, for example `spv.ReasonInsufficientFinality`:

| `Reason` | What to do |
| --- | --- |
| `ReasonInsufficientFinality` | Fewer than `W` momentums follow the payment. Wait, extend the state and check the same evidence again. |
| `ReasonTooFewKnownProducers` | Fewer than ten known producers support the momentum. Wait as above, usually for about eleven momentums after the payment. If `ThroughHeight` of `state.ProducerSupport()` stays behind while the state grows, the headers may be made up. |
| `ReasonHeightOutOfWindow` | Compare the momentum with `Tip()`. If it is newer, extend the state. If it is older, this state no longer has it. A larger `RetainHeaders`, up to 4096, prevents that from now on. To check it anyway, use a second state: start from an anchor before the payment, stop fewer than `RetainHeaders` momentums after it, and collect the evidence with that anchor. |
| `ReasonMissingEvidence` | The bundle does not contain this block. Check the address and height, and collect again. |
| `ReasonMissingProof` | The bundle contains the block, but not the momentum that confirmed it. `fetch-bundle` already says so in a `NOTE`. Ask another node for the momentum. If all name the same one and the payer is an embedded contract, the payment can be real, but [this version cannot check it](contract-batches.md#sends-that-no-momentum-names). |
| `ReasonGenesisMismatch` | The evidence was collected for another anchor, or without `--genesis-config`. Collect it with the anchor file of this state. |

Any [other reason](verification-reports.md#reason-codes) means that the evidence or the
settings are wrong.

### Open the state of `watch`

[Start from a built-in checkpoint](anchor-configuration.md#start-from-a-built-in-checkpoint)
and leave `watch` running. A Go program opens the state file with the same settings:

```go
state, err := spv.LoadTrustedState("state.json", anchor, spv.VerifyOptions{
	Policy:             spv.Policy{RetainHeaders: 4096},
	KnownProducersJSON: knownProducers, // the bytes of known-producers.json
	MinKnownProducers:  10,
	ExpectedContext:    &pin,
})
```

`pin` is a `[32]byte` with the fingerprint of these settings, and `LoadTrustedState` needs
it. This command prints it in hexadecimal, as `fingerprint` in `verification_context`, and
`hex.Decode(pin[:], []byte(text))` reads it. Review the settings and [store the
pin](#persist-and-resume):

```sh
zenon-spv inspect-config --genesis-config anchor.json --retain-headers 4096 \
  --known-producers known-producers.json --json
```

Take the program and the package from the same version. A new version can contain a newer
checkpoint. Then the same settings have another fingerprint, and `LoadTrustedState` returns
an error until you review them again and store the new pin.

`watch` itself does not take the list. It only follows the headers, and the state file does
not name the list.

After a stop of more than eleven hours, or after you have put back an older state, `watch`
catches up faster than your program can check, and drops momentums whose payments nobody has
checked. Then follow the chain in steps. First check the payments in the state, then run
`watch --once --batch-size 1000`, and repeat both until it no longer advances. If your
database or the evidence for a payment fails, try again before the next step. A node can also
make up an entry, which never gets evidence. If one stops you for long, leave out the node that
names it.

While `watch` runs, the state also moves on when your program cannot check a payment. If the
evidence for a payment keeps failing, the state drops its momentum after about eleven hours,
and nobody has checked it. One of two nodes can cause this on purpose. So stop `watch` before
that and find the node that fails, or let your program run `watch --once` itself, only after it
has checked the payments. The [Python program](accept-payments.md#the-program) works like this.

Make copies of the state file and of your database together. If you go on from a copy, the
state must not be newer than the database. Otherwise the payments in between are left out. See
[keep copies](accept-payments.md#keep-copies-and-move-to-another-computer).

A loaded state does not follow the file. Load it again to see newer momentums. If `watch`
has stopped, or if its nodes stand still, you get no error, only no newer momentums. So
look at the time of the tip each time:

```go
tip, _, _ := state.Tip()
if made, ok := state.TimeAtHeight(tip); !ok || time.Since(made).Abs() > 10*time.Minute {
	log.Print("watch or its nodes stand still, or this clock is wrong")
}
```

## Select trust inputs

Pass the independently selected chain ID, anchor height and 32-byte anchor
hash to `NewVerifiedState`. To reuse the anchor file that the CLI reads with
`--genesis-config`, pass its bytes to `spv.ParseGenesisConfigJSON`. It applies the
CLI's strict format and 16 KiB bound and does not authenticate the file.
Provide `ProtocolProfileJSON` for v2 using the same [anchor-bound activation
profile](header-versions.md) as the CLI.
`ProducerScheduleJSON` makes authorization under a finite, operator-attested
schedule mandatory. Leave it nil without a schedule. An empty file is an error.
Select these inputs independently of evidence providers.
Leave `ProtocolProfileJSON` nil on a network without v2. Then only v1 is accepted. Here too
an empty file is an error.

Without a schedule, headers signed by any key are accepted. Whoever supplies the
headers can then make up momentums after your anchor, with payments in them. A schedule
cannot cover momentums that do not exist yet. For new momentums pass
[known producers](producer-set-verification.md#11-known-producers) in
`KnownProducersJSON`, or take headers only from nodes that you trust.

`ProducerScheduleJSON` and `KnownProducersJSON` take files of the same format, which
`derive-producer-schedule` writes. The package checks the `schedule_hash` in them. Do not
use a schedule of recent momentums from your nodes as the list of known producers. If the
nodes make up momentums, their own keys are in it.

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

1. Pass a [version 1 JSON bundle](fetch-bundle.md#bundle-format) with only
   headers to `Extend`. Use the returned state after `ACCEPT`. The first
   header must link to the current tip. After the extension the window must
   hold at least `W` headers, so the first bundle from a new anchor needs at
   least `W`. A smaller one returns `REFUSED` with `ReasonWindowNotMet`, and
   its headers are not kept. Reopening with a larger `W` has the same effect
   until one bundle fills the window. When collecting with `fetch-bundle`,
   pass `--genesis-config anchor.json` with the verifier's anchor so the
   bundle claims it; see [headers for a resumed
   state](fetch-bundle.md#headers-for-a-resumed-state).
2. Pass a proof-only bundle to `VerifyAccountBlock`, `VerifyCommitment`,
   `VerifyCommitments`, or `VerifySegment`. Both bundle types carry the
   configured chain ID, and the anchor hash as `claimed_genesis`. Single
   commitment and segment calls use zero-based indices. When collecting with
   `fetch-bundle --proof-only`, pass `--genesis-config anchor.json` using the
   same independently selected
   anchor as the verifier. The collector checks the configured chain ID and
   any fetched momentum at the anchor height, and refuses a range that ends
   at or below the anchor height. The verifier checks the proof against its
   retained headers.
3. For an accepted inclusion, compare the result's account address, block
   height and block hash with the independently selected request. Except for
   `VerifyAccountBlock`, the calls also accept valid evidence for another
   block. The result also identifies the committing momentum by height and hash.
   Read `Proven`, `NotProven` and `TrustAssumptions` for that result. Use
   typed labels such as `spv.GuaranteeContentInclusion` and
   `spv.TrustConfiguredAnchor` to check them. Batch and segment proof
   claims are on the per-item results. Exported labels name possible
   guarantees and assumptions, and only `Proven` identifies the guarantees
   established by that result. An accepted inclusion always lists
   `HEADER_CHAIN_INTEGRITY` and `PRODUCER_AUTHORIZATION` under `NotProven`.
   They belong to the headers, and the result of `Extend` lists them. A state
   with a schedule adds `TRUST_EXTERNAL_PRODUCER_SCHEDULE` to the
   `TrustAssumptions` of every accepted result. A state with known producers adds
   `TRUST_KNOWN_PRODUCERS` to every accepted inclusion.
   Addresses, hashes and token standards are raw byte arrays. `FormatAddress` and
   `FormatTokenStandard` give the `z1…` and `zts1…` forms, and `ParseAddress` and
   `ParseTokenStandard` read them. Nodes write a hash as `%x` does.
4. An accepted `VerifyAccountBlock` result or `VerifySegment` item also carries
   the block's type, recipient, amount, token standard, consumed
   send hash and data hash in `Block`. The verifier recomputed the block hash
   from these values, so read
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
`VerifiedState` with `encoding/json`: that returns an error, and in `v0.1.0-rc2` and
earlier it writes an empty object without one.

Use `spv.ContextFingerprint(anchor, opts)` to compute the same settings
fingerprint as `zenon-spv inspect-config --json`. Build `opts` from the anchor,
window policy, profile and schedule you selected independently of the
checkpoint. Leave `ExpectedContext` nil when deriving a pin. When supplied,
the helper checks that it matches the settings. Review the [context
fingerprint](verification-context.md) before pinning it.

Set `opts.ExpectedContext` to that reviewed pin before calling
`spv.LoadTrustedState(path, anchor, opts)`. The same pin can also be
checked by `spv.NewVerifiedState` before the first extension. Store the pin
that you reviewed. A pin computed from the current options at every start
always matches them, so a missing schedule would go unnoticed.

The checkpoint must already exist. For a missing file
`errors.Is(err, fs.ErrNotExist)` is true. Protect its provenance and storage,
including trust in evicted ancestry. Matching the settings pin and revalidating
the retained window cannot authenticate the file's history.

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
