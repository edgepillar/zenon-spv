# Documentation Index

This folder mixes current operator guidance with historical review
artifacts. Start with the current docs below; use the review files as
audit history.

## Start here

- **Try it on live data:** the README checks [a real
  payment](../README.md#try-it-against-live-mainnet) in a few seconds. The operator
  guide's [trial](operator-pilot.md#trial-inputs-from-public-nodes) adds a producer
  schedule and saved settings, and the
  [query consumer](query-report-consumer.md#try-it-on-the-trial-report) reads its report.
- **Use it in a program:** [accept payments](accept-payments.md) in a shop, with an
  example in Python, or use the [Go API](public-go-api.md) or the
  [CLI workflow](operator-pilot.md).
- **Understand a result:** [what `ACCEPT` proves](trust-model.md), and the fields
  and reason codes in [JSON reports](verification-reports.md).
- **Go on after a stop:** [when a payment does not
  arrive](accept-payments.md#when-a-payment-does-not-arrive), when the nodes [contradict
  the state](anchor-configuration.md#start-again-from-an-older-momentum), and when the
  network [starts version 2 momentums](header-versions.md#continue-after-a-network-starts-v2).
- **Check the release**, in three independent steps of a few minutes each:
  [files and attestation](release-attestations.md#verify-the-release-files),
  [rebuild the programs](candidate-artifacts.md#rebuild-the-programs), and
  [build and test on your own computer](independent-host-evidence.md).
- **Report a problem:** [`SECURITY.md`](SECURITY.md) for a vulnerability, and an
  issue for everything else.

## Current guidance

- [`SECURITY.md`](SECURITY.md) — supported versions and how to report a
  vulnerability privately.
- [`release-procedure.md`](release-procedure.md) — the steps that produced
  `v0.1.0-rc1`, `v0.1.0-rc2` and `v0.1.0-rc3`, for later releases.
- [`native-roadmap.md`](native-roadmap.md) — adopted product milestones and
  separate consensus/state-root research tracks.
- [`typed-state-roadmap.md`](typed-state-roadmap.md) — experimental typed
  queries, snapshot preparation and production gates.
- [`research-tracks.md`](research-tracks.md) — Zeno, state-root, ledger and
  node experiments separate from the native preview.
- [`STATUS.md`](STATUS.md) — scoped native and Zeno delivery results and open gates.
- [`typed-query-readiness.md`](typed-query-readiness.md) — acceptance
  scope, selected sources and recorded attempts.
- [`retention-policy.md`](retention-policy.md) — independent K/W settings,
  format compatibility, migration, and bounded history.
- [`trust-input-lifecycle.md`](trust-input-lifecycle.md) — input provenance,
  schedule/profile renewal, and controlled restart procedures.

- [`architecture.md`](architecture.md) — shipped verifier components,
  current guarantees, and forward roadmap.
- [`trust-model.md`](trust-model.md) — what each `ACCEPT` does and does
  not prove.
- [`verification-contract.md`](verification-contract.md) — native-client
  trust inputs, bounded results, and acceptance gates for further work.
- [`verified-state-api.md`](verified-state-api.md) — immutable application
  state, captured policy, and trusted local resume.
- [`retained-state-queries.md`](retained-state-queries.md) — explicit CLI proof
  queries against a trusted local window, without state writes or new headers.
- [`state-writer-locks.md`](state-writer-locks.md) — exclusive ownership across
  stateful commands, read-only query coexistence, and companion-file rules.
- [`verification-context.md`](verification-context.md) — opt-in settings
  diagnostics, metadata exclusion, and reproducible configuration fingerprints.
- [`verification-reports.md`](verification-reports.md) — versioned JSON command
  reports, per-proof guarantees, and separate persistence and error outcomes.
- [`build-identity.md`](build-identity.md) — privacy-filtered executable source
  metadata and explicit unknown/modified build handling.
- [`go-vulnerability-scan.md`](go-vulnerability-scan.md) — govulncheck runs for
  each native target on Go changes, `main` pushes and a weekly schedule.
- [`fuzzing.md`](fuzzing.md) — the weekly fuzz workflow, reproducing a failing
  input and running fuzz targets locally.
- [`independent-host-evidence.md`](independent-host-evidence.md) — commands and
  expected results for checking the `v0.1.0-rc3` preview on your own host.
- [`candidate-artifacts.md`](candidate-artifacts.md) — exact tested native
  executables, report-bound manifests and independent archive/pin checks.
- [`release-attestations.md`](release-attestations.md) — manual Sigstore
  attestations for published release assets and how to verify them.
- [`candidate-stream.md`](candidate-stream.md) — bounded experimental transport,
  exact payload preservation and explicit qualification limits.
- [`operator-pilot.md`](operator-pilot.md) — explicit trust/state preparation,
  bounded watch/restart and retained-only consumer workflow.
- [`query-report-consumer.md`](query-report-consumer.md) — independently selected
  expectations, actual verifier exits and complete target/guarantee matching.
- [`block-observer.md`](block-observer.md) — pinned child binaries, a single
  read-only consumer call and explicit optional proof-only collection.
- [`observer-report-consumer.md`](observer-report-consumer.md) — complete bounded
  observer diagnostics, actual outer process exits and explicit mode/count checks.
- [`consumer-resource-observation.md`](consumer-resource-observation.md) —
  application versus sampler exits, isolated private staging, bounded local
  observation and empty post-exit checks.
- [`state-inspection.md`](state-inspection.md) — read-only retained-window
  diagnostics, effective depth ranges, and trusted-state boundaries.
- [`native-benchmarks.md`](native-benchmarks.md) — reproducible local verification
  costs, allocation reporting, and explicit workload limits.
- [`retained-capacity-benchmarks.md`](retained-capacity-benchmarks.md) — full
  K=16/256/4096 workload costs, saved size and measurement boundaries.
- [`shared-query-resources.md`](shared-query-resources.md) — shared immutable
  query observations at K=256/4096, one/four workers, and concurrent mixed-outcome
  node-corpus checks.
- [`selected-observer-resources.md`](selected-observer-resources.md) — fixed
  signed-capture observer costs at K=256/4096 and concurrency one/four, with
  preserved process records and explicit memory/latency limits.
- [`live-signed-batch-observation.md`](live-signed-batch-observation.md) — five
  real signed blocks consumed as a complete read-only batch, with exact target
  refusals, preserved raw evidence and explicit one-gateway limits.
- [`signed-batch-observer-resources.md`](signed-batch-observer-resources.md) —
  fixed replay costs for five distinct signed blocks at K=256/4096 and
  concurrency one/four, with all raw samples and process outcomes preserved.
- [`joined-pipeline-resources.md`](joined-pipeline-resources.md) — complete
  synthetic collector/verifier/consumer/observer observations and private-file
  staging costs with retained fault and cleanup outcomes.
- [`private-staging-observations.md`](private-staging-observations.md) — metadata
  sampler usage, fixed-state repeated cycles and fresh-call recovery; nullable
  file allocation and sampled-peak limitations remain explicit.
- [`state-read-allocations.md`](state-read-allocations.md) — bounded file reads,
  allocation reductions and preserved saved-state verification checks.
- [`bundle-read-allocations.md`](bundle-read-allocations.md) — bounded proof-file
  allocation hints, unchanged read/decoding contracts and measured load costs.
- [`address-checksum-allocations.md`](address-checksum-allocations.md) —
  sequential checksum inputs, independent node-fixture address bytes and native
  decoder allocation observations.
- [`rpc-data-hash-allocations.md`](rpc-data-hash-allocations.md) — bounded
  scratch storage for valid RPC data preimages, preserved Base64 failures and
  native decode/hash allocation observations.
- [`rpc-response-read-allocations.md`](rpc-response-read-allocations.md) — capped
  response-buffer growth, unchanged byte/error contracts and complete client-call
  allocation observations.
- [`rpc-optional-base64-allocations.md`](rpc-optional-base64-allocations.md) —
  ignored line endings excluded from large key/signature output-buffer sizing,
  exact decoding behavior and native allocation observations.
- [`content-hash-allocations.md`](content-hash-allocations.md) — shared canonical
  encoding, immutable index sorting, differential checks and before/after costs.
- [`flat-content-resources.md`](flat-content-resources.md) — node-derived content
  scaling, bounded repeated-list costs and compiled process memory observations.
- [`delayed-inclusion.md`](delayed-inclusion.md) — independent node/Python
  mixed-height fixtures and compiled v1/v2 delayed-query coverage.
- [`conformance.md`](conformance.md) — implemented conformance cases,
  known gaps, and production follow-ups.
- [`independent-signatures.md`](independent-signatures.md) — Python-recomputed
  node-corpus messages, independent OpenSSL verification and native CI reports.
- [`compiled-query-conformance.md`](compiled-query-conformance.md) — compiled
  collector/verifier processes, loopback peer faults, and retained-query reports.
- [`local-watch-scenarios.md`](local-watch-scenarios.md) — reproducible
  multi-peer RPC faults, verification outcomes, and persistence checks.
- [`rpc-query-binding.md`](rpc-query-binding.md) — local query validation,
  response height/account binding, and quorum treatment of mismatched replies.
- [`rpc-diagnostics.md`](rpc-diagnostics.md) — endpoint-free error formatting,
  retained error causes, peer positions, and private-data boundaries.
- [`rpc-envelope-allocations.md`](rpc-envelope-allocations.md) — validated
  extension discard, unchanged response guards and native allocation observations.
- [`account-amount-validation.md`](account-amount-validation.md) — signed-value
  ambiguity prevention across RPC and offline proof inputs, with node vectors.
- [`account-envelope-validation.md`](account-envelope-validation.md) — supported
  account layouts, anchor chain binding, and post-genesis block shape checks.
- [`contract-batches.md`](contract-batches.md) — node-derived batch ordering,
  direct child inclusion, and descendant-hash conformance boundaries.
- [`fetch-bundle.md`](fetch-bundle.md) — explicit peer selection, bounded
  query options, output behavior, and checkpoint provenance for bundle assembly.
- [`producer-set-verification.md`](producer-set-verification.md) —
  opt-in producer authorization via operator-attested per-momentum
  schedules.
- [`resource-bound-measurements.md`](resource-bound-measurements.md) —
  empirical basis for the resource limits now wired into `Policy`.
- [`state-commitment-audit.md`](state-commitment-audit.md) — Phase 0
  audit; source-cited findings on what go-zenon does (and does not)
  authenticate today, and the external dependencies that would be
  required for an accepting `StateValueProof` path.
- [`sentry-sentinel-role.md`](sentry-sentinel-role.md) — the role
  boundary between provider availability and proof authority;
  prevents Sentinel-attested values from ever being labeled
  `STATE_VALUE_INCLUSION`.
- [`bitcoin-header-conformance.md`](bitcoin-header-conformance.md) — proposed
  offline Bitcoin header and transaction-binding conformance, its unselected
  use case and open Momentum-Mahi v5 checkpoint questions.

## Historical review material

- [`state-proof-plan.md`](state-proof-plan.md) — original v1/v2 state
  commitment investigation and acceptance boundary.
- [`state-proof-implementation-plan.md`](state-proof-implementation-plan.md)
  — original envelope and refusal implementation plan.

- [`peer-review.md`](peer-review.md) — original 2026-05 peer-review fix
  list.
- [`peer-review-plan.md`](peer-review-plan.md) — implementation plan for
  that peer-review batch; retained as history now that the core fixes
  are represented in code and current docs.
- [`adversarial-review-brief.md`](adversarial-review-brief.md) —
  original adversarial review prompt; some statements are intentionally
  stale and are superseded by the finding reports and current docs.
- [`adversarial-review-findings-claude.md`](adversarial-review-findings-claude.md)
  and [`adversarial-review-findings-codex.md`](adversarial-review-findings-codex.md)
  — finding reports with post-review resolution notes.
- [`stress-test-from-reference.md`](stress-test-from-reference.md) —
  historical stress-test report for the imported reference branch.
