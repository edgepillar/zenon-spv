# Trust Model

This document states what an `ACCEPT` verdict from `zenon-spv` does
and does not prove. Read it before integrating against the verifier.

The vault's formal frame is at
`zenon-spv-vault/spec/architecture/bounded-verification-boundaries.md`
(G1–G3 guarantees, NG1–NG6 non-guarantees). This file is the
operator-facing summary plus the project-specific caveats.

## Tri-state semantics

The verifier returns one of three outcomes per spec §4.1:

- **ACCEPT** — every gate the verifier could evaluate passed.
- **REJECT** — evidence was present but cryptographically invalid.
- **REFUSED** — evidence was missing, incomplete, or exceeded
  declared bounds. The verifier deliberately does not guess.

Integrators must handle all three. Collapsing REFUSED into ACCEPT
silently breaks the refusal semantics. Collapsing REFUSED into REJECT
discards the distinction between "I have proof this is wrong" and "I
cannot evaluate this with the evidence I have".

## What ACCEPT proves today

The exact proof depends on the verifier path that returned `ACCEPT`.
`Result.Proven` is the machine-readable source of truth.

- Header verification proves every header in the range hashes to its
  claimed `HeaderHash` and carries a valid Ed25519 signature against
  its claimed `PublicKey`.
- Header verification proves the header chain links contiguously from a
  trusted anchor (the embedded mainnet genesis, an embedded checkpoint,
  or a previously persisted `HeaderState` tip), and that the times of these
  momentums increase. The time of an anchor is not known, so it is not compared.
- Commitment verification proves each verified commitment's
  `MomentumContent` recomputes to the same `ContentHash` the
  verifier-bound header committed.
- Segment verification proves each account block's `BlockHash`
  recomputes; the public key is bound to the address via the go-zenon
  `PubKeyToAddress` rule; the Ed25519 signature verifies;
  account-chain linkage matches a *locally-verified* parent (a rejected
  block cannot become the parent of a subsequent block).
- For commitment proofs, the committing momentum sits inside the
  retained window and at least `W` headers extend past it
  (`tip.Height ≥ evidence.Height + W`).
- When `--schedule <path>` is configured, header verification also
  proves producer authorization against that operator-attested
  per-momentum schedule. Without `--schedule`, producer authorization
  is explicitly not proven.

## What ACCEPT does NOT prove

### Today (depends on CLI configuration)

1. **Producer-set / quorum authorization, when `--schedule` is not
   configured.** The verifier always checks the Ed25519 signature
   matches the claimed `PublicKey`. An operator schedule adds authorization
   relative to that input; no configuration proves network election:
   - **Without `--schedule`** (default): the producer-set check is
     skipped. The CLI prints the tier-1 caveat. Whoever supplies the
     headers can sign made-up ones with any key, also with a new one.
     Such a chain can start from your trusted anchor. It can go on until
     the next embedded checkpoint, or without a limit after the last one.
     It can contain account blocks that its author can sign, and blocks of
     embedded contracts, which have no signature. Required schedule
     matching restricts accepted signers relative to an additional
     externally trusted input.
   - **With `--known-producers`**: a block is accepted only in a momentum
     that at least ten producers of a list support. This protects against
     made-up headers, unless ten of these producers cooperate or have lost
     their keys. The list must be right. It can be old, so new momentums
     need no schedule. See
     [known producers](producer-set-verification.md#11-known-producers).
   - **With `--schedule`**: each header's
     `(height, TimestampUnix, PubKeyToAddress(PublicKey))` triple
     must match the operator-attested schedule. The CLI prints
     the tier-2 caveat. Implementation details: see
     [`producer-set-verification.md`](producer-set-verification.md).

_(Bundle resource bounds — previously listed here — are now
enforced via `Policy.Max*` defaults and `proof.LoadHeaderBundleBounded`.
See `docs/resource-bound-measurements.md` for the empirical
rationale.)_

### Structural (intentional NG by spec)

3. **Finality.** ACCEPT inside the retained window does not imply
   the chain will never reorganize past the verified anchor.
   `Policy.W` controls the required strict-past header depth for a
   commitment. Meeting that threshold is not a consensus finality proof.
   A node of version 0.0.10 replaces up to 30 of its momentums with a longer
   branch, so the default of 6 allows such a replacement and 60 does not.

4. **Canonical chain determination (NG6).** This verifier sees one
   chain. It cannot tell whether that chain is the network's
   canonical history versus a peer-coordinated fork — multi-peer
   agreement narrows but does not close this gap. On 15 November 2026, 44 of
   86 mainnet producers left this chain at one momentum. It confirmed a
   transaction that older node versions refuse. If such producers go on with
   a branch of their own, both branches have real producers, so
   [known producers](producer-set-verification.md#11-known-producers) do not
   decide this either.

5. **Censorship detection (NG3).** The verifier cannot know what
   was withheld.

6. **Cross-verifier agreement (NG4).** Two verifiers given
   disjoint evidence may both ACCEPT incompatible chain views.

7. **State transition correctness (NG1).** `ChangesHash` is bound
   but not independently recomputed — that would require
   re-executing every embedded contract call.

8. **State-value or balance inclusion (NG-state, also tracked as the
   `STATE_VALUE_INCLUSION` guarantee in code).** Current
   `CommitmentEvidence` proves account-header inclusion under
   `ContentHash`; it does not prove that an address had balance X or
   state value V at a height. The verifier reserves
   `GuaranteeStateValueInclusion` as a future guarantee value AND
   the `VerifyStateValue` API surface for accepting consensus
   state-value proofs, but ships them as **refused-by-design today**:
   per the source-cited audit in
   [`state-commitment-audit.md`](state-commitment-audit.md),
   current-protocol go-zenon has no authenticated state root for an
   accepting `StateValueProof` to bind to. The wire envelope exists
   for forward compatibility; this roadmap is explicitly NOT
   pursuing the go-zenon protocol change that would unblock it.

   The distinction matters in three ways:

   - **`STATE_VALUE_INCLUSION` MUST mean "proven under a
     consensus-bound state commitment."** Never "attested by a
     provider" or "fetched from an RPC." Calling an attested value
     `STATE_VALUE_INCLUSION` would lie about the trust assumption.
   - A future **Sentinel/Sentry-attested mode** (if ever pursued)
     lands as a SEPARATE mode and a SEPARATE `Guarantee` value
     (e.g. `STATE_VALUE_ATTESTED`). It is a weaker trust tier and
     must be named distinctly.
   - **State indexing / balance lookup** infrastructure (node RPCs,
     explorers, wallets) is provider work, not verification work,
     and lives in other repos.

   See [`state-proof-plan.md`](state-proof-plan.md) for the original
   plan and [`state-proof-implementation-plan.md`](state-proof-implementation-plan.md)
   §"Three distinct tracks" for the boundary discipline.

## Caveat tiers

The CLI surfaces one of three caveats with every ACCEPT, naming
which trust assumptions are open:

### Tier 1 — No producer authorizer configured

```
CAVEAT: producer-set authorization is not enforced. ACCEPT means
local consistency under the configured trust root and checkpoints,
not full Zenon chain validity.
```

This is the caveat printed when the CLI is invoked without
`--schedule <path>` (the default behavior for `verify-*` and
`watch`). It is also printed when `--schedule` is omitted from
any test build that drives `VerifyHeaders` directly.

### Tier 2 — Operator-attested producer schedule

When `--schedule <path>` is configured, ACCEPT under an attested
schedule prints:

```
CAVEAT: producer-set authorization is checked against an operator-
attested schedule derived from RPC snapshots, not from locally
observed embedded-contract state. ACCEPT is not canonical-chain
proof.
```

### Tier 3 — Locally derived producer-set transitions (future)

When the verifier can observe Pillar register/revoke events from
committed momentums itself, the schedule-source caveat disappears.
The NG-class structural caveats (finality, canonical chain,
censorship, cross-verifier agreement, state transitions) remain.

## Weak subjectivity and checkpoints

The verifier anchors on:

- The **embedded mainnet genesis trust root** (`internal/verify/genesis.go`),
  whose chain ID, height and expected hash are compiled configuration.
  The [genesis observation cross-check](genesis-cross-check.md) compares
  locally recomputed peer envelopes with that expected pin.
- An **embedded checkpoint list** (`internal/verify/checkpoints.go`).
  Header hashes at checkpoint heights are required to match; a
  mismatch returns REJECT/`CheckpointMismatch`. A configured mainnet
  anchor at a checkpoint height must match too; otherwise the verifier
  refuses the configuration before it reads any evidence.
- A **persisted `HeaderState`** once one exists. The persisted state's
  genesis is authoritative; an inbound bundle's `claimed_genesis`
  becomes informational on resume.

These are **weak-subjectivity** anchors. Structural validation and context
consistency do not establish release or trust-input authenticity. Obtain
the binary, configured anchors and checkpoints, and any trusted local
state through independently authenticated channels. A genesis cross-check
can detect malformed, inconsistent or unexpected peer envelopes relative
to an expected pin; it does not authenticate those channels or prove
operator independence. It neither replaces a checkpoint list nor repairs
an untrusted binary or saved-state file.

## Multi-peer agreement vs quorum proof

The `MultiClient` requires k-of-n agreement across peer RPC responses.
Repeated configured URLs are rejected before querying, so the same entry
cannot contribute multiple votes. Spellings that net/http requests identically
count as repeats: scheme and host case, a default port, an empty path and a
fragment. Other aliases or routes may still reach the same service; this local
check does not prove independence.
This is a peer-disagreement detector, not a consensus proof. Multiple
peers can serve the same wrong chain (collusion, shared upstream,
operator-controlled), and the verifier cannot distinguish that from
genuine consensus. Treat agreement as a *liveness/honesty signal* and
trust attestation, not as evidence of canonical history.

## Terminology

This repo describes itself as an "SPV", matching the spec. In
practice, the implementation behaves differently by configuration:

- **Without `--schedule`**: closer to a **bounded attestation
  verifier** — proves local consistency against attested anchors,
  not full chain validity. Whoever supplies the headers can sign
  made-up ones with any key.
- **With `--schedule`**: closer to a full SPV under tier-2 trust
  assumptions — the elected producer for each slot must sign,
  per the attested schedule. The schedule's provenance and the
  structural NG caveats above remain.

Closing the structural NG caveats (finality, canonical chain,
censorship, cross-verifier agreement, state-transition correctness)
is beyond what any SPV-class verifier can promise.
