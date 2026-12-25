# JSON verification reports

Use `--json` on `verify-headers`, `verify-commitment`, `verify-segment`, or
`verify-state-value` to receive one schema-versioned JSON object on stdout.
Put flags before the bundle path. The default and `--json=false` retain the
existing text output. Watch does not support this report format.

```sh
zenon-spv verify-segment --json --retained-only \
  --genesis-config anchor.json --state trusted-state.json proof-only.json
```

The report is emitted after verification and any state save attempt. It always
includes the captured [verification context](verification-context.md) when
setup completes. `--show-context` adds no separate line in JSON mode.

## Completion and verification are separate

Check the **process exit code** before using the report. Require a complete
JSON object with supported `schema_version`, the expected command and mode,
matching `exit_code`, and the required result references and guarantees.
An inclusion result only covers its identified target under the stated trust
inputs. It does not establish a balance, state execution, canonicality, or
consensus finality. A report is an unsigned local diagnostic, not a portable
proof receipt or an authentication mechanism.

The [reference query consumer](query-report-consumer.md) provides a strict,
bounded whole-batch check for retained-only commitment and segment reports,
including actual process status and independently selected expectations.
Report-file and executable integrity remain caller responsibilities.

| Process exit | Top-level `outcome` | `error` | Meaning |
| --- | --- | --- | --- |
| 0 | `ACCEPT` | `null` | All requested checks accepted and any requested state save returned success. |
| 1 | `REJECT` | `null` | At least one implemented validity check failed. |
| 2 | `REFUSED` | `null` | The verifier could not establish the requested result. |
| 64 | `null` | `usage` | The parsed invocation is invalid. |
| 70 during setup | `null` | `operational` | Configuration, bundle decoding, writer ownership, or state loading failed. |
| 70 during saving | `ACCEPT` | `operational` at `persistence` | Evidence accepted, but saving failed. This is not successful command completion. |
| 70 during lock release | Prior outcome, if available | `operational` at `state_lock` | Releasing writer ownership failed; state may already be saved. |

Worst-result ordering remains REJECT, then REFUSED, then ACCEPT. Header or
setup failure stops proof evaluation. An accepted header row followed by a
refused proof does not make the overall request accepted. Missing proof arrays
produce REFUSED, never an empty successful query. State-value proofs have no
accepting implementation.

Flag syntax errors (including unknown flags, invalid Boolean syntax, and
`--help`) occur before JSON mode is selected: stdout is empty, diagnostics
remain on stderr, and exit 64 is preserved. Once flags parse and JSON mode is
selected, operational errors use fixed stage/category fields instead of raw
error text. Ordinary reported results and errors leave stderr empty.

Syntax failures use the fixed diagnostic `arguments: invalid command syntax`,
without echoing option names or values. Explicit help still prints usage.
An unknown subcommand also omits the supplied name and prints usage. These
failures do not load trust inputs, acquire a state writer lock, or query RPC.

If encoding fails or a stdout write returns an error, the process exits 70
and attempts to write a fixed diagnostic to stderr. A closed stdout pipe can
instead terminate the process through the platform's SIGPIPE behavior.
Stdout may be absent or partial; even an apparently complete report cannot
override a failing process exit. A state
save that already succeeded is **not rolled back** by a later output failure.
Text output follows the same rule. In `v0.1.0-rc2` and earlier, the `verify-*`
commands ignored a failed write of their text and could exit 0 although the last
lines, such as the caveats, were lost.
There is no transaction spanning the state file and the report destination.

## Schema version 1

| Field | Meaning |
| --- | --- |
| `schema_version` | Integer `1`; consumers must reject unsupported versions. |
| `command` | The selected `verify-*` command. |
| `mode` | Requested `extend` or `retained_only` mode. |
| `exit_code` | Intended process exit code before report-output errors. |
| `outcome` | `ACCEPT`, `REJECT`, `REFUSED`, or `null` when no overall verification outcome is available. |
| `error` | `null`, or `{ "stage": "...", "category": "usage" or "operational" }`. |
| `persistence` | `not_requested`, `not_attempted`, `read_only`, `saved`, or `failed`; see below. |
| `verification_context` | The [settings](verification-context.md) in context schema version 1, 2 or 3, or `null` if setup stopped before context capture. |
| `verification_tip` | `{ "hash": "...", "height": ... }` for the state used after successful extension or retained-state validation; otherwise `null`. This is not a freshness claim. |
| `state_trust` | External assumptions of that state, as an array. |
| `results` | Ordered result rows for checks actually performed, including setup refusals/rejections. |
| `caveats` | Existing acceptance caveats when the overall verification accepted, even if saving subsequently failed. |

Error stages are `arguments`, `genesis`, `protocol_profile`, `bundle`, `schedule`,
`known_producers`, `state_lock`, `state`, `context_pin`, `context`, `verification`, or
`persistence`. These are
diagnostic stages, not proof reasons. Decoding an invalid/ambiguous bundle is
an operational error; an oversized bundle is a resource REFUSED result.
Byte or array-count refusals during decoding use the `bundle` scope with the
matching `ReasonOversized*` code. They precede state loading and context
capture, so they do not identify an evaluated segment or block. Empty segments
that reach evaluation retain their synthetic `segment` reference.

Stateful commands enforce [writer ownership](state-writer-locks.md) before
loading state. Contention or an unavailable lock is an operational setup
failure, not a proof REJECT or REFUSED. Retained-only queries do not take a
writer lock or create its companion file.

`not_requested` means no state destination was configured. `not_attempted`
means a destination was configured but execution stopped before saving.
`read_only` records requested retained-only mode: it never saves, even on
failure. `saved` means the existing save API returned success on this platform.
`failed` does not guarantee the old file is intact: a failure after rename
can leave new bytes visible with durability unconfirmed. See the existing
[persistence boundary](watch-persistence.md).

Each result row contains:

- `reference`: a scope and optional input indices/target described below.
- `outcome` and `reason`: uppercase outcome and stable `Reason...` tokens,
  preserving the verifier's tri-state semantics. See [reason codes](#reason-codes).
- `failed_at`: the underlying verifier index, or `-1` if not applicable.
- `proven`, `not_proven`, `trust_assumptions`: explicit arrays, including `[]`
  for empty lists. A missing guarantee is not established. Never combine
  guarantees from unrelated rows into a stronger claim about one target.

With `--show-blocks`, `verify-segment` adds two members to the row of every accepted
block. Other rows do not have them:

- `block`: the block's `address`, `height`, `hash`, `block_type`, `to_address`,
  `token_standard`, `amount`, `from_block_hash` and `data_hash`. The verifier calculated
  the hash of the block from these values, so read them here instead of in the bundle.
  Addresses and tokens have their usual text form, `z1…` and `zts1…`. `amount` is a string
  with an integer in base units, because many JSON readers round large numbers. Block type
  2 is a send of a user, 3 a receive, and 4 and 5 are the same for an embedded contract.
- `momentum`: `hash`, `height` and `timestamp_unix` of the momentum that confirmed the
  block. The time is the one that its producer signed, in seconds since 1970.

The text report shows the same after each accepted block. `v0.1.0-rc2` does not have this
option, and the [reference consumer](query-report-consumer.md) refuses a report with it.

Reference scopes and indices:

| Scope | Reference |
| --- | --- |
| `bundle`, `state`, `headers` | A whole-input, trusted-state, or header-extension result. |
| `commitments`, `segments`, `state_value_proofs` | The requested proof array was missing or empty. |
| `commitment` | Zero-based `index`, `momentum_height`, and input `account_header` triple. |
| `segment` | Zero-based segment `index`; per-block results also include `block_index` and input `account_header`. Synthetic segment refusals have no block reference. Decode-time resource refusals use `bundle` instead. |
| `state_value_proof` | Zero-based proof `index` and input `momentum_height`. Consult the input entry for its other claim fields; none are authenticated today. |

An `account_header` has raw hex `address`, unsigned `height`, and hex `hash`.
References describe input claims even when REJECTED or REFUSED; only the
associated accepted guarantees authenticate anything about them. Arrays keep
input order, and index zero is explicitly present. Heights, chain IDs, and
context values can reach the full unsigned 64-bit range. Use a lossless JSON
integer parser; JavaScript's ordinary `JSON.parse` number representation is
not sufficient for every valid value.

## Reason codes

`reason` in this report, in [`watch --json` events](watch-events.md) and in
`Result.Reason` of the [Go API](public-go-api.md) uses the same names. The Go package
has a constant for each one that it returns. `REJECT`
means that the input contradicts a rule or your trust inputs. This can be a false
claim or only the wrong file. `REFUSED` means that the check could not be
completed, so it says nothing about the claim. Text output adds a message with
the heights and values. JSON output leaves it out.

### Trust inputs and state

| Reason | Outcome | Meaning | What to do |
| --- | --- | --- | --- |
| `ReasonOK` | `ACCEPT` | The check accepted. | Read `proven` to see what it establishes. |
| `ReasonMissingEvidence` | `REFUSED` | There is nothing to check: a missing or empty array, an index outside the bundle, a segment without blocks, or a state without headers. For `VerifyAccountBlock`, the bundle does not contain the requested block. In `watch`, the peers did not supply the same headers in time. | Collect again. The range must contain the momentum that holds the block. |
| `ReasonGenesisMismatch` | `REJECT` | `claimed_genesis` in the bundle is not the configured anchor. | Pass the file that `fetch-bundle --checkpoint` wrote with `--genesis-config`. To keep your own anchor, collect with `fetch-bundle --genesis-config` and that file. |
| `ReasonChainIDMismatch` | `REJECT` | The bundle, a header or a block has another chain ID than the anchor. | Check the anchor file and the peers. |
| `ReasonCheckpointMismatch` | `REJECT` | A mainnet header differs from the checkpoint that is built into the program for its height. | Do not continue with this source. |
| `ReasonProtocolProfileRequired` | `REFUSED` | A version 2 header needs an activation profile. | See [header versions](header-versions.md#continue-after-a-network-starts-v2). |
| `ReasonInvalidProtocolProfile` | `REFUSED` | The activation profile is not valid. The CLI stops earlier, with exit 70 at `protocol_profile`. | Correct the profile. |
| `ReasonProtocolProfileMismatch` | `REFUSED` | The state was made with another activation profile. The CLI stops earlier, with exit 70 at `state`. | Use that profile, or start a new state. |
| `ReasonProtocolProfileCoverage` | `REFUSED` | The height is above `valid_through` in the profile, or not above its anchor. | [Renew the profile](trust-input-lifecycle.md) after a review. |
| `ReasonHeaderVersionInactive` | `REJECT` | The profile expects the other header version at this height. | Check `v2_from_height`. |
| `ReasonInvalidRetentionPolicy` | `REFUSED` | The number of retained headers is out of range or does not fit the state. The CLI reports a wrong `--retain-headers` as a usage error with exit 64. | See [retention policy](retention-policy.md). |
| `ReasonUninitializedState` | `REFUSED` | Go API only: the `VerifiedState` was not created by this package. | Use `NewVerifiedState` or `LoadTrustedState`. |

### Headers

Some of these also apply to the account blocks of a segment.

| Reason | Outcome | Meaning | What to do |
| --- | --- | --- | --- |
| `ReasonBrokenLinkage` | `REJECT` | `previous_hash` is not the hash of the header or block before it. | At `failed_at` 0 the bundle usually does not start right after the state's tip, for example because it was used before. Collect the next headers. |
| `ReasonHeightNonMonotonic` | `REJECT` | The height is not one above the previous height. | As above. |
| `ReasonTimestampNotIncreasing` | `REJECT` | The header has no time, or its time is not later than the time of the header before it. No node accepts such a momentum. | Do not trust this source. |
| `ReasonInvalidHash` | `REJECT` | The hash calculated from the fields is not the claimed hash. | Do not trust this source. |
| `ReasonPublicKeyMissing` | `REJECT` | There is no public key. | As above. |
| `ReasonSignatureMissing` | `REJECT` | There is no signature. | As above. |
| `ReasonInvalidSignature` | `REJECT` | The key has a wrong length, or the signature does not verify. | As above. |
| `ReasonInvalidResourcePrice` | `REJECT` | A version 1 header has a resource price, or a version 2 header has one below 1000. | As above. |
| `ReasonUnsupportedHeaderVersion` | `REFUSED` | The header version is not 1 or 2. | A newer verifier is needed. |
| `ReasonUnauthorizedProducer` | `REJECT` | The producer schedule lists another producer or another time for this height. | Check where the schedule comes from. |
| `ReasonProducerSetUnknown` | `REFUSED` | The producer schedule does not cover this height. | Derive and review a schedule that covers it. |
| `ReasonWindowNotMet` | `REFUSED` | The state would hold fewer than W headers. | Give the first bundle at least W headers. |

### Inclusion

| Reason | Outcome | Meaning | What to do |
| --- | --- | --- | --- |
| `ReasonHeightOutOfWindow` | `REFUSED` | The state does not hold the header of this momentum. It is older than the retained headers or above the tip. In `watch`, the peers are behind the oldest retained header. | Retain more headers with `--retain-headers`, or start a state just before the block. |
| `ReasonInsufficientFinality` | `REFUSED` | Fewer than W headers follow the momentum. | Extend the state and query again. |
| `ReasonTooFewKnownProducers` | `REFUSED` | Only with [known producers](producer-set-verification.md#11-known-producers): fewer than the required number of them signed the momentum or a later one. | Extend the state and query again. If the state grows and the reason stays, the headers may be made up. Compare them with other nodes. |
| `ReasonMissingProof` | `REFUSED` | The bundle has no commitment for this block, or the commitment has no content list. | Collect the range that contains the momentum of the block. A send of an embedded contract can be [missing from the content](contract-batches.md#sends-that-no-momentum-names) of its momentum. This version cannot prove it. |
| `ReasonInvalidContent` | `REJECT` | The content list does not match the content hash in the header. | Do not trust this source. |
| `ReasonNotMember` | `REJECT` | The block is not in the content of this momentum. | Check the height, the address and the hash. |

### Account blocks

| Reason | Outcome | Meaning | What to do |
| --- | --- | --- | --- |
| `ReasonParentNotAccepted` | as the earlier block | An earlier block of the same segment was not accepted. | Look at the first row of the segment that is not `ACCEPT`. |
| `ReasonAddressMismatch` | `REJECT` | The block belongs to another address than the segment. | Do not trust this source. |
| `ReasonPublicKeyAddressMismatch` | `REJECT` | The public key does not belong to the address. | As above. |
| `ReasonEmbeddedMustNotSign` | `REJECT` | A block of an embedded contract has a public key or a signature. | As above. |
| `ReasonInvalidAmount` | `REJECT` | The amount is negative or needs more than 255 bits. | As above. |
| `ReasonInvalidAccountBlockEnvelope` | `REJECT` | The chain ID or height is zero, the previous hash does not fit the height, or the block type does not fit the address. | As above. |
| `ReasonUnsupportedAccountBlockVersion` | `REFUSED` | The verifier does not know this account-block version. | A newer verifier is needed. |
| `ReasonUnsupportedAccountBlockType` | `REFUSED` | The block type is not 2 to 5. Genesis blocks have type 1. | These blocks cannot be checked. |

### Size limits

All of these are `REFUSED`. Split the query, or see the
[resource bounds](resource-bound-measurements.md).

| Reason | Over the limit |
| --- | --- |
| `ReasonOversizedBundle` | Bytes of the bundle file |
| `ReasonOversizedHeaders` | Headers |
| `ReasonOversizedEvidence` | Commitments, or entries in their content lists |
| `ReasonOversizedSegment` | Segments, their blocks, or the text of an amount |
| `ReasonOversizedStateProof` | State-value proofs, their nodes, or their bytes |

### `watch` and state values

| Reason | Outcome | Meaning | What to do |
| --- | --- | --- | --- |
| `ReasonRetainedHeaderMismatch` | `REFUSED` | The peers agree on a header that differs from the retained one at the same height. | Find out which history is right. If the peers are right, [start again from an older momentum](anchor-configuration.md#start-again-from-an-older-momentum). |
| `ReasonTargetHeaderMismatch` | `REFUSED` | The fetched headers do not end with the header that the peers named first. | `watch` tries again. If it repeats, check the peers. |
| `ReasonUnsupportedStateCommitment` | `REFUSED` | Version 1 and 2 headers do not commit to account state, so no state value can be accepted. | See the [verification contract](verification-contract.md). |
| `ReasonMalformedStateProof` | `REFUSED` | A state-value proof has no nodes, an empty node or a repeated node. | As above. |
| `ReasonInvalidStateProof` | none | Reserved. No current check returns it. | |
| `ReasonStateKeyMismatch` | none | Reserved. No current check returns it. | |
| `ReasonStateValueMismatch` | none | Reserved. No current check returns it. | |

## Privacy and resource boundaries

Reports omit file paths, RPC URLs, raw operational error strings, arbitrary
verifier messages, protocol-profile `Source`, producer peer audit metadata,
and state-proof keys/claimed values/proof nodes. They still contain selected
account targets, chain configuration, hashes, and outcomes. Treat this query
information according to the application's privacy policy before sharing it.
Flag parser diagnostics and normal text mode retain their existing behavior.

The existing bundle byte/count limits run before report rows are collected.
Reports keep only result envelopes and selected references, not full evidence
or header arrays. JSON mode collects and encodes the report in memory; the
existing limits are not a total process-memory or cumulative-query budget.
No new RPC calls, state writes, acceptance paths, or stronger trust guarantees
are introduced by choosing JSON output.
