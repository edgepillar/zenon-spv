# zenon-spv Architecture

This is a short, repo-local overview. The authoritative spec, notes, and
architecture decisions live in the sibling `zenon-spv-vault` repo.

Use the [verification contract](verification-contract.md) and
[trust model](trust-model.md) for the native verifier's results. The
[native roadmap](native-roadmap.md) and [typed-state roadmap](typed-state-roadmap.md)
track the current work for each scope.

## Frame

The SPV implements the bounded-verification architecture described in
`zenon-spv-vault/spec/architecture/bounded-verification-boundaries.md`.
What that means in practice for callers:

- ACCEPT means the verifier path's explicit checks passed for a single
  locally observed chain view. Header verification proves linked,
  signed Momentum headers. Commitment verification proves
  account-header inclusion under a Momentum `ContentHash`. Segment
  verification proves signed account-block data whose headers were
  included by those commitments.
- The result records the selected mode's trust assumptions. Select
  `--schedule` for operator-attested producer authorization. With the
  default policy, apply the tier-1 caveat in the [trust model](trust-model.md).
  Consensus finality and network-wide agreement require their own evidence.
- REJECT means evidence was present but cryptographically invalid.
- REFUSED means evidence was missing, incomplete, or exceeded declared
  bounds. The verifier does not guess on REFUSED — callers must handle it
  distinctly from ACCEPT/REJECT.
- The architecture explicitly cannot detect censorship (NG3), canonical
  chain identity (NG6), or cross-verifier disagreement (NG4). Do not use
  this verifier for use cases that require those properties.

## Components (shipped)

- `internal/chain/` — thin shim over `go-zenon`'s `nom.Momentum`,
  exposing only the verifier-required subset of fields.
- `internal/verify/` — verifier core: `Outcome`, `Result`, `Policy`,
  `GenesisTrustRoot`, `HeaderState`, `VerifyHeaders`, `VerifyCommitment`,
  `VerifySegment`, `AcceptanceCaveat`.
- `internal/proof/` — wire format. JSON `HeaderBundle` today; ADR 0001
  reserves a protobuf3 `oneof`-keyed form for the additive Merkle
  upgrade.
- `internal/fetch/` — JSON-RPC client and `MultiClient` with k-of-n
  agreement; powers `cmd/fetch-bundle` and the watch loop.
- `internal/syncer/` — stateful watch loop. Persists on every successful
  ACCEPT (persist-before-advance); fatal-after-N consecutive save
  failures.
- `cmd/zenon-spv/` — CLI dispatcher (`verify-headers`,
  `verify-commitment`, `verify-segment`, `watch`).
- `cmd/fetch-bundle/` — bundle fetcher.
- `tools/verify-mainnet-genesis/` — recompute the mainnet genesis trust
  root from multiple peers.
- `tools/derive-checkpoints/` — generate checkpoint commitment evidence
  for the embedded checkpoint list.
- `tools/derive-producer-schedule/` — derive an operator-attested
  per-momentum producer schedule for `--schedule`.

## Phases (shipped vs deferred)

- ✅ **Phase 0** — scaffold, dependencies, lint/test infra, CLI shell.
- ✅ **Phase 1** — header verifier MVP.
- ✅ **Phase 2** — commitment-membership verification under `r_C` (sorted-flat).
- ✅ **Phase 3** — account-segment verification.
- ✅ **Phase 4** — header-state persistence + offline resume.
- ✅ **Phase 5a** — verifier-as-service watch loop with multi-peer fetch.
- ✅ **Trust hardening** — embedded mainnet genesis + multi-peer genesis tool + embedded checkpoint list.
- ✅ **Resource bounds enforcement** — `Policy.Max*` defaults + `proof.LoadHeaderBundleBounded`; bundle bytes, header count, per-commitment and aggregate flat evidence members, per-segment and aggregate segment blocks all capped. See `docs/resource-bound-measurements.md`.
- ✅ **Producer-set verification (opt-in)** — per-momentum (height + timestamp + producing-address) schedule wired through `--schedule`; tier-2 caveat under operator attestation. Local derivation from chain-observed Pillar register/revoke events remains a future phase (tier 3).
- **Experimental typed state** — the configured v3 path derives its root
  from the accepted header and checks the selected typed keys under the
  pinned profile, schedule and context. The owned chain-69 result and its
  scope are recorded in the [BatchEntry evidence](typed-query-evidence-2026-11-27.md).
- ⏳ **Phase 6** — full CLI conformance harness.
- ⏳ **libp2p / WebRTC transport** — later.

The [peer review plan](peer-review-plan.md) and
[original state-proof plan](state-proof-plan.md) retain the baseline design.

## Cross-cutting decisions

- ADR 0001 (`zenon-spv-vault/decisions/0001-proof-serialization.md`):
  protobuf3 wire format with a `oneof` discriminator for commitment
  evidence so the future Merkle-branch upgrade is additive. The JSON
  bundle shipped today carries the same structure.
- ADR 0002 (`zenon-spv-vault/decisions/0002-genesis-trust-anchor.md`):
  embedded mainnet trust root + multi-peer recompute tool.
- ADR 0004 (`zenon-spv-vault/decisions/0004-producer-set-quorum-check.md`):
  producer-set check originally deferred, then reopened and implemented
  as opt-in operator-attested per-momentum schedules exposed via
  `--schedule`. See [`producer-set-verification.md`](producer-set-verification.md).
