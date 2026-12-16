# Bitcoin header and transaction-binding conformance

**Status** — Proposed research track. The `internal/bitcoin` package is
unused by `spv.go`, every command and every acceptance path.

The [research history](native-research-history.md#reuse-and-later-tracks)
starts Bitcoin work only with a concrete use case and its own Bitcoin Core
header/retarget conformance, transaction-to-Merkle binding, and reorg and
freshness model. This package supplies the two conformance pieces offline
and implements the reorg and freshness model below. The use case remains
unselected.

## Candidate use case

[Momentum-Mahi v5][v5-bridge] proposes Bitcoin-buried checkpoints of Zenon
momentums. A future verifier could check that a Bitcoin transaction carrying
such a commitment is buried k headers deep in a chain verified from an
independently selected Bitcoin checkpoint. That result would be additional
anchor-selection evidence. It would not replace the trusted Zenon anchor or
the producer schedule, and it would never carry `STATE_VALUE_INCLUSION`.

v5 is a specification at [`242c63c`][v5-commit], one day after the
[`e59730a`][v4-commit] revision that the independent hostile review audited.
v5 activates vault custody only after its Stage 2 consensus, and its
checkpoint rule requires a MomentumQC, which only Momentum v4 carries. No
deployed network produces these checkpoints.

A header and inclusion verifier also cannot supply BitVM2's 1-of-N guarantee.
It inherits the honest-supermajority assumption for state transitions.
v5 finding C12 records this, and v5 requires a validity proof of the
`d_btc` execution in addition to the MomentumQC.

## Implemented rules

| Rule | Bitcoin Core behavior followed | Evidence |
| --- | --- | --- |
| Proof of work | `CheckProofOfWork`: refuse negative, zero, overflowing and above-limit `nBits`; hash at most the target | [`arith_uint256` compact vectors][core-arith]; genesis |
| Difficulty | `GetNextWorkRequired`: `nBits` equals the expected value; every 2016 blocks use the period's first and last times, clamp by four and cap at the limit | [`pow_tests` vectors][core-pow]; mainnet H32256 and H907200 |
| Median time past | Time above the median of the previous eleven | Unit and checkpoint-window refusals |
| Version floors | Height 227931 needs 2, 363725 needs 3, 388381 needs 4 | Boundary tests |
| Chain work | Sum of `GetBlockProof` after the checkpoint | Genesis work `0x100010001` |

`NewChain` takes a caller-selected checkpoint: height, header, the time
of its period's first block and up to ten prior times. It checks their
internal consistency and the header's proof of work. It cannot show that the
checkpoint belongs to the most-work chain. `Extend` verifies a batch of
successors and changes nothing unless every header passes. Its error names
the first failing header. `CheckNotFuture` applies the two-hour local-clock
rule separately because it depends on the caller's time.

`ParseTransaction` decodes one serialization, with or without witness data,
as Bitcoin Core's `UnserializeTransaction` does. It requires minimal
CompactSize encodings within `MAX_SIZE`, refuses trailing bytes, unknown
optional data and an all-empty witness record, and bounds every vector by
the bytes that remain before allocating it. It then applies
`CheckTransaction`: inputs and outputs present, non-witness size within the
weight limit, output values and their total within `MAX_MONEY`, no duplicate
inputs, a 2–100 byte coinbase script and no null outpoint outside a
coinbase. It also refuses a weight above the 4,000,000-unit block limit,
which no block can hold. Scripts, signatures and spent amounts stay
unchecked.
`TaprootOutputKey` reads only a version 1, 32-byte witness program.

`VerifyTxInclusion` decodes both transactions and hashes their non-witness
serializations. The coinbase branch fixes the tree depth, since every leaf
has the same depth. The first transaction must be a coinbase, and no later
position may hold one. A
transaction or coinbase whose serialization, or non-witness serialization,
is 64 bytes is refused because its bytes are indistinguishable from an inner
node (CVE-2017-12842). A right child equal to its left sibling
is refused, as in Bitcoin Core's `CPartialMerkleTree`. This closes the
duplicated-subtree positions of CVE-2012-2459, so the index is the
transaction's actual position. Proofs deeper than 20 levels are refused.
The Merkle root commits to txids, which exclude witness data. The returned
transaction therefore carries no witness, even when the proof supplies a
witness serialization. Witness data is bound only by the coinbase's BIP141
commitment, which is not checked.

Not covered: test networks and their minimum-difficulty or BIP94 rules,
proposed consensus changes, full block validation, scripts and witness
commitments, networking and peer selection, Zenon checkpoint parsing, and
secp256k1 or Taproot verification.

## Reorg and freshness model

1. The Bitcoin checkpoint is a trust input with the
   [same lifecycle](trust-input-lifecycle.md) as the Zenon anchor. No branch
   replaces it; a branch from below it is refused.
2. `Connect` verifies a branch from any retained height with the same rules
   as `Extend`, rebuilding the retarget period and median-time window at the
   fork. It skips headers that are already active. A failing branch changes
   nothing and its error indexes the submitted slice. A valid branch that
   is not adopted is not retained, so a later call cannot extend it. The
   caller buffers such a branch and resubmits it from its fork point with
   the new headers.
3. The branch becomes active only with strictly more work than the active
   headers it replaces. A tie keeps the first verified branch, like Bitcoin
   Core's first-seen rule. Work, not length, decides.
4. A peer can withhold newer headers and present an abandoned branch as
   buried. `Burial` therefore reports depth only when `CheckTipFresh` accepts
   the tip: no more than a caller-selected, positive age behind the caller's
   clock and no further ahead than the two-hour limit. Callers with a clock
   also apply `CheckNotFuture` to each received header.
5. After a recent checkpoint, every header carries prevailing-difficulty
   work. Lowering difficulty first requires a full 2016-block period of such
   headers, and then at most by four.
6. The consuming protocol chooses k, the age bound and its value limits.
   This package reports depth only.

Mainnet forks cannot be mined for tests. The fork-choice tests use a
regtest-like profile inside the package: a 2^255 limit and a four-block
retarget interval. They mine branches that win by work, tie, lose, cross a
retarget with faster blocks, and fail one rule. A reorganization at each of
heights 10–13 must leave the state that verifying the winning branch from
the checkpoint produces.

## Fixture provenance

[`mainnet-vectors.json`](../internal/bitcoin/testdata/mainnet-vectors.json)
holds 59 mainnet headers, H0–H2, H30240, H32234–H32260, H905184 and
H907179–H907205, and block 100000 with its four transactions. They were
fetched on 9 December 2026 from the blockstream.info and mempool.space
Esplora APIs, which returned identical bytes. Each hash was recomputed and
each range links. The H30240 and H32255 times and the H32256 `nBits` equal
the Bitcoin Core `pow_tests` inputs. The file has 12,992 bytes and SHA-256
`77445548a7fd502aaa479b427acca9724c427a13394513a3a06775be6e214c19`.

[`mainnet-transactions.json`](../internal/bitcoin/testdata/mainnet-transactions.json)
holds a transaction with one taproot key-path input and the segwit coinbase
from H907200, each with its Esplora Merkle proof. They were fetched on
10 December 2026 from both APIs, which returned identical data. Both proofs
reach the H907200 Merkle root, and a chain from the H907190 checkpoint
buries that block six deep. The file has 3,791 bytes and SHA-256
`f7c57ce55992ba0bdc03bba341420392efea9fc87c20d2659ac580f2bf3986ce`.

The compact and retarget vectors are constants from Bitcoin Core
[`v29.0`][core-v29].

## Open questions for v5 checkpoints

These follow [v5 §4][v5-bridge] and gate any checkpoint reader.

1. **Omission.** The earliest-buried rule needs the complete set of
   conflicting checkpoints. A tweaked P2TR output looks like any other, so a
   bootstrapping node learns checkpoints only from peers. It cannot detect
   an omitted earlier checkpoint, and protection rests on an honest peer.
   Spending each checkpoint output in the next checkpoint, from a pinned
   first outpoint, would make the sequence linear and SPV-verifiable.
   Raised upstream as [#12][v5-issue-12].
2. **Internal key.** Checking `Q = P + t·G` needs `P_internal` for the epoch
   and secp256k1 arithmetic. The specification should state how that key is
   authenticated without the history the checkpoint anchors.
   Raised upstream as [#13][v5-issue-13].
3. **Committee binding.** The preimage omits the next epoch's committee
   root. Binding it would let a client authenticate MomentumQC signers from
   the checkpoint and verify one QC per epoch.
   Raised upstream as [#14][v5-issue-14].
4. **Size.** The text says 88 bytes; the listed preimage has 95
   (11 + 4 + 8 + 8 + 32 + 32). Raised upstream in [#11][v5-issue-11].
5. **Script paths.** BIP341 places the script-tree root in the `TapTweak`
   input. A checkpoint hash in that position leaves no script path, so
   vault outputs with connector scripts need a nested commitment.
   Raised upstream as [#15][v5-issue-15].
6. **Tree format.** v5 freezes `smt-v1`. The [3 December maintainer
   response](STATUS.md) describes a future `smt-v2` with a different proof
   encoding. Raised upstream as [#16][v5-issue-16].
7. **Dependencies.** Tweak checks need secp256k1 and MomentumQC checks need
   BLS12-381 pairings. v5 finding H05 requires audited libraries. This
   module depends only on `golang.org/x/sys`, so adding either is a separate
   decision.

Upstream [#17][v5-issue-17] covers checkpoint signing. RFC 9591 FROST
signatures do not verify under BIP-340, and RFC 9591 defines no Taproot
tweak.

[v5-bridge]: https://github.com/0x3639/zenon-consensus-upgrade/blob/242c63c567ad69dcd7388043a6b904a30e62a3e4/website/docs/bitcoin-l2/trust-minimized-btc-bridge.md
[v5-commit]: https://github.com/0x3639/zenon-consensus-upgrade/commit/242c63c567ad69dcd7388043a6b904a30e62a3e4
[v4-commit]: https://github.com/0x3639/zenon-consensus-upgrade/commit/e59730ae0a59ae3c62cc815de264ca5cb67e3ddd
[v5-issue-11]: https://github.com/0x3639/zenon-consensus-upgrade/issues/11
[v5-issue-12]: https://github.com/0x3639/zenon-consensus-upgrade/issues/12
[v5-issue-13]: https://github.com/0x3639/zenon-consensus-upgrade/issues/13
[v5-issue-14]: https://github.com/0x3639/zenon-consensus-upgrade/issues/14
[v5-issue-15]: https://github.com/0x3639/zenon-consensus-upgrade/issues/15
[v5-issue-16]: https://github.com/0x3639/zenon-consensus-upgrade/issues/16
[v5-issue-17]: https://github.com/0x3639/zenon-consensus-upgrade/issues/17
[core-v29]: https://github.com/bitcoin/bitcoin/tree/v29.0
[core-pow]: https://github.com/bitcoin/bitcoin/blob/v29.0/src/test/pow_tests.cpp
[core-arith]: https://github.com/bitcoin/bitcoin/blob/v29.0/src/test/arith_uint256_tests.cpp
