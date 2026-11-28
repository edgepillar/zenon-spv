# Mixed-version header profiles and checkpoint compatibility

**Status** — Proposed for SPV and protocol review. D2.5 follows the selected
[owned BatchEntry result][owned]. The source baseline is
[`d4db743`][baseline].

## Existing behavior

Native [header verification][native] supports v1 and v2. The v2 profile binds
the exact anchor and the first incoming v2 height through a finite end height.
The [experimental v3 verifier][v3] accepts a v3 suffix after its configured
anchor with an independently selected context pin and finite producer
schedule. The [owned run][owned] used v1 genesis and a trusted v1 H2 anchor,
then accepted v3 H3–H127. Its three-row query used H126 and W=1. The run
qualifies that selection, including the direct v1-to-v3 boundary on chain 69.

The [two reviewed source cohorts][cohorts] use the same 208-byte v3 header
layout and Settlement proof and ABI rules. The existing context fingerprints
bind their exact node and executor revisions. That difference remains
significant for checkpoints, query results and reproduction.

## Proposed compatibility registry

Use a bounded registry with explicit, reviewed entries. Use a versioned
canonical encoding with required fields and unique entry identities.
Select the registry version and digest through the caller's trust
configuration before parsing candidate headers. Entries are immutable under
their published identities. Unknown rules, networks, profiles or source
tuples refuse selection.

| Record | Required binding |
| --- | --- |
| Protocol rules | Header wire and hash layout per version, signatures and producer identity, admissible transitions and their evidence requirements. For typed reads, also bind root and key derivation, canonical proof encoding, ABI/schema and work ceilings. |
| Network profile | Chain ID and full genesis hash, selected full anchor, applicable rules and finite coverage. Bind each transition to the incoming height, exact predecessor and activation evidence, with the accepted authority and finite producer schedule named. |
| Source qualification | Exact node, executor and SDK revisions, relevant source trees and the conformance or execution receipts for this tuple. Admit a successor tuple to an existing rule set only after review of the affected byte and behavior contracts. |

Network authority and source qualification have separate checks. A matching
source tuple establishes which program and evidence were reviewed. The
independent network profile establishes where those rules may apply. The
selected configuration carries both bindings into the resulting contexts.

## Transition and retained state

1. Start from the independently selected chain, genesis, anchor height
   and full hash. Use a bounded accepted-parent record or an independently
   authenticated activation assertion tied to that exact predecessor. The
   incoming header supplies candidate bytes for verification.
2. Select the next codec and validation rules using the profile and the
   predecessor. Record the first incoming activation height separately
   from predecessor enforcement. Admit a direct transition only when it
   appears in the selected profile. Compare the candidate version under those
   rules, then verify its chain ID, immediate linkage, hash, signature and
   producer authorization. A finite configured schedule carries its declared
   external trust. Validate every header in a batch before publishing the new
   state, including headers outside the retained tail.
3. Pin the rule, profile, source qualification, schedule and limits in a
   separately versioned, domain-separated header context with a canonical
   preimage. Bind the query context to that header context and its own
   proof, key and ABI rules and limits. Use the full retained height and
   hash to read StateRoot from an accepted root-bearing header. W counts
   required accepted successors. K bounds retained history.
4. Preserve the native checkpoint readers for state-file versions 1–3
   and the current experimental v4 reader with their existing schemas
   and contexts. A future mixed-version checkpoint has its own format
   and version, an independent expected byte digest and trusted local-file
   provenance. Decode under the selected context and revalidate all retained
   headers before using or truncating the state. Refuse ambiguous formats
   and context mismatches.
5. Treat profile, fork, schedule or pin rotation as a new explicit
   selection. Replay complete available evidence from an independently
   trusted common anchor, or require a new independently authenticated
   checkpoint covering the missing history. Write any successful conversion
   to a separate, owned destination and retain the original checkpoint.
   Keep cached query results bound to their original header and contexts.

The proposed mixed-version reader refuses missing selection or activation
inputs. Evidence that contradicts a fully selected rule is rejected. Existing
readers keep their recorded outcomes and reason codes.

## Evidence required before implementation acceptance

| Case | Existing evidence and required successor control |
| --- | --- |
| Unknown profile or source tuple | Current exact cohort and profile checks provide a baseline. Verify that an unknown registry entry, missing admission evidence or inconsistent tuple fails before a state handle is created. |
| Early v3 and downgrade | The archived chain-69 boundary and native v1/v2 boundary tests are starting inputs. Verify the selected positive transition and reject a correctly encoded early v3 or later downgrade in that same sequence. Include missing or contradictory predecessor activation data and a foreign same-height hash. |
| Coverage and failed extension | Verify the exact last allowed height and refuse a request outside coverage. A bad early header in a batch must preserve the preceding state and saved bytes, even when it would be evicted. |
| Legacy checkpoint and restart | Replay native versions 1–3 and experimental v4 through their original readers. Verify version and context confusion, missing ancestry, a failed conversion and a restart with the newly selected checkpoint. |
| Fork, source and pin rotation | Verify that a valid header or checkpoint from a different selection cannot supply authority for the requested hash. Check both positive replay from the selected anchor and refusal of an old query pin after rotation. |
| Typed result | Preserve full H/hash/root and query scope through the existing three-row consumer. Check independent byte framing, work limits, strict ABI and actual completed output on the selected host. |

Reuse the original [opening and replay evidence][owned],
[native transition controls][native-tests] and
[pinned checkpoint refusals][checkpoint-tests] for their recorded scope.
Exercise new registry and framing behavior with small fixtures first.
Integrated qualification still requires the agreed node's actual activation,
restart and reorg behavior under the selected profile. The SPV maintainer and
protocol reviewer must agree on the authority for transition evidence and
approve the registry entry before admitting it. Production eligibility
continues through G3–G6 and applicable G7 in the [typed-state roadmap][roadmap].

[baseline]: https://github.com/edgepillar/zenon-spv/tree/d4db743dfa605bf80fd809367d115bb6c53ff32e
[owned]: typed-query-evidence-2026-11-27.md#successful-owned-batchentry-query-on-28-november
[native]: ../internal/verify/protocol_profile.go
[v3]: experimental-v3-owned-state.md
[cohorts]: reference-gas-source-cohort.md#source-selection
[native-tests]: ../internal/conformance/protocol_profile_test.go
[checkpoint-tests]: ../internal/verify/experimental_v3_checkpoint_test.go
[roadmap]: typed-state-roadmap.md#gates
