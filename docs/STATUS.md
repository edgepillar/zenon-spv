# Status

The selected owned experiment ran on 28 November 2026 at `c64f545`.
[PR #450](https://github.com/edgepillar/zenon-spv/pull/450) records that result.
Its Linux consumer and
parent oracle use the separately qualified source `58e03fa`. The frozen
native review candidate remains `6ecc231`. [Source and evidence details](typed-query-readiness.md) ·
[Native review ledger](review-candidate-changes.md)

| Delivery and gate | Scoped state |
| --- | --- |
| D0 / G0 | One chain-69, domain 1, batch 0 attempt was selected and bound to its runner, contract and component sources. Its one-run authorization was consumed. |
| D1–D2 / G1 | The experiment checked the configured H2 anchor and v3 range H3–H127 under finite closed-ledger producer slots. Intended-network agreement remains open. |
| D3 and native D5 / G2 | The selected owned read succeeded at H126. Three present rows matched one header root and all 17 stored gateway fields matched. Exact-main macOS reproduced the result offline. |
| D4 | The collector and native CLI derive and read one selected Phase 1 vault balance. The retained empty L2 commitment supports a checked absence at a test path. The first actual vault value needs deployment provenance, a selected account and token, and a matching post-deposit batch and proof. [Read-only storage consumer](owned-l2-storage-read.md) |
| N2 / G3 | The full-identifier reorg and reopen comparison is recorded. A supported node/profile decision and wider lifecycle qualification remain open. |
| N1 and S1 / G4 | Keep the snapshot transport and typed-root checks separate. R1 still needs an authorized representative capture. [Data intake](https://github.com/edgepillar/zenon-spv/issues/270) |
| G5 | Intended-network trust inputs and a scoped consumer pilot remain open. |
| D6 / G6 | Independent review and authenticated distribution remain open for each proposed release scope. |
| G7 | Applicable hash/profile decisions require their own evidence. |

| Active track | Next action |
| --- | --- |
| Zeno read-only | Select one post-deposit vault balance and obtain its bounded proof for the exact batch already bound on L1, or obtain the accepted L1 batch evidence alongside that proof. |
| Native v1/v2 | The native CLI replay matched five preselected v2 testnet targets. Choose the next account-block identity, trust inputs and named consumer independently for acceptance. [Historical replay](native-archived-cli-replay.md) · [Native pilot scope](native-roadmap.md#start-the-real-consumer-pilot) |

## Retained reference-gas renewal attempts

| Run and source | Terminal outcome and record |
| --- | --- |
| [44961621978](https://github.com/edgepillar/zenon-spv/actions/runs/44961621978/attempts/1), `740518e` | `UNKNOWN` at fixture deposit. [Opening replay](typed-query-evidence-2026-11-27.md#opening-and-terminal-outcomes) |
| [45905746425](https://github.com/edgepillar/zenon-spv/actions/runs/45905746425/attempts/1), `f058474` | `UNKNOWN` at fixture configuration. [Opening replay](typed-query-evidence-2026-11-27.md#opening-and-terminal-outcomes) |
| [46148797542](https://github.com/edgepillar/zenon-spv/actions/runs/46148797542/attempts/1), `c64f545` | `DEVNET_CONSUMER_ACCEPTED` for the selected owned read. [Accepted query](typed-query-evidence-2026-11-27.md#successful-owned-batchentry-query-on-28-november) |

Earlier source cohorts and attempts retain their
[15 November evidence records](typed-query-evidence-2026-11-15.md)
and [readiness history](typed-query-readiness.md).
