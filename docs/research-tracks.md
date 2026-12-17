# Research and experimental tracks

These tracks are separate from the native v1/v2 read-only inclusion
preview described in the [README](../README.md) and [status](STATUS.md).
They do not change its guarantees, and
production `STATE_VALUE_INCLUSION` remains refused.

The [typed-state delivery plan](typed-state-roadmap.md) tracks the first
Zeno BatchEntry consumer. Its [query contract draft](batch-entry-query-contract.md)
and [original-node conformance report](selected-original-node-conformance.md)
record preparation and remaining gates; production `STATE_VALUE_INCLUSION`
remains refused.

The [experimental offline BatchEntry CLI](experimental-batch-entry-cli.md)
can inspect explicit local configuration and query a provider document. The
[bounded collector](experimental-batch-entry-collection.md) prepares that
untrusted input; trust settings, the local request and both expected context pins
require independent selection. A matching positive witness and completed
consumer run on the selected network remain open acceptance gates.

The separate [three-witness query and CLI](experimental-batch-context-query.md)
binds BatchEntry, domainRecord and domainConfig to one owned H/hash/root and
explicit context. Pinned read-only checkpoint reuse avoids replaying an evicted
anchor prefix while rechecking the retained headers and preserving local-file
trust assumptions. Paired collector continuation selectors retain the original
anchor and omit already held headers from transport. Its synthetic offline
consumer does not close those network acceptance gates or establish
submission-time configuration.

The explicit [checkpoint export](experimental-checkpoint-export.md) command
can create the initial local artifact after that same query matches. It streams
checkpoint bytes and a separate completion/consumer report while preserving
the existing independently pinned trusted import and read-only query paths.

The separate [native cache forward-replay experiment](cache-forward-replay.md)
records a full-identifier preflight fix and real-manager recovery controls on
one selected node source. It leaves the verifier's guarantees and state-value
refusal unchanged.

The separate [patch-snapshot lifetime experiment](patch-snapshot-lifetime.md)
checks explicit release in two short-lived patch readers, unchanged recovery
behavior and recorded DB regressions. It makes no permanent-leak or production
resource-budget claim.

The [ledger rollback-target experiment](momentum-rollback-target.md) records
four missing-target API panics in its parent and explicit errors in its candidate,
with valid rollback and manager reopen preserved. It leaves state-value acceptance
refused and does not start the network or full node.

The [public startup-record experiment](public-chain-startup-records.md)
checks stored genesis/frontier records before downstream initialization. Its
real-manager comparison records four parent API panics and five inconsistent
successful starts, followed by candidate refusals and preserved healthy reopen.
The fixture, source and execution limits remain explicit.

The separate [candidate state-root research](../tools/gen-state-root-vectors/README.md#separate-retention-and-resource-observations)
now checks retained compressed NodeTree records and canonical proofs under four
finite archive/pruned policies, with physical closed-file lengths, child peak
RSS and elapsed API samples recorded separately. Synthetic local samples leave
production resource budgets, hash-bound retained-version provenance and state
proof acceptance unqualified.

The separate [complete fixture seed and retained tail comparison](../tools/gen-state-root-vectors/README.md#scale-churn-and-complete-fixture-seed-with-retained-tail) adds finite scale/churn experiments with the unchanged NodeTree bulk API. Independent roots, proofs and retained graph records must match sequential pruning; separately preserved local resource samples do not qualify snapshot import, authenticated history or production budgets.

The [bounded churn series workflow](../tools/ledger-inventory/README.md#summarize-a-completed-series)
combines protected reports for up to 64 consecutive raw-ledger transitions
without reading ledger payloads.

The separate [bulk guard and shared-root checks](../tools/gen-state-root-vectors/README.md#bulk-ordering-staged-retry-and-shared-roots) exercise staged retry, empty commits, serial zero/delete accumulation and retained references. Deliberately incomplete bulk inputs produce coherent proofs that fail against independently selected complete fixture roots; this does not authenticate snapshots or enable production state proofs.

The separate [retained empty-root and last-node checks](../tools/gen-state-root-vectors/README.md#retained-empty-roots-and-last-node-reclamation) distinguish committed empty versions and canonical absence from missing/pruned history. Independent roots, proofs and compressed records bind last-leaf reclamation and reinsertion through clean reopen/compaction; network trust and production state-proof gates remain open.

The isolated [maximum-height counterexample](../tools/gen-state-root-vectors/README.md#low-level-uint64-height-boundary-counterexample)
also binds the candidate's observed regular Commit wrap to origin and subsequent
base loss. Three finite cases remain refused, including an empty-root match.
This low-level synthetic boundary establishes no production reachability or fix;
strictly increasing profile-bounded heights remain a separate caller requirement.

The separate [serial staging and injected replay checks](../tools/gen-state-root-vectors/README.md#serial-staging-and-injected-replay-boundaries)
bind failed replacement replay, partial accumulation, stage loss on clean reopen
and complete retries to independent roots/proofs. Default batch replay returns
nil; custom interface errors are explicit research inputs. All consumers refuse.

The separate [terminal state-tree Stop proposal](state-tree-terminal-stop.md)
records stopped-instance reopening and controlled concurrent build admission
against the current-node identity proposal. It adds no runtime acceptance.
