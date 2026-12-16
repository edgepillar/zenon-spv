# Documentation, portable leaves and native CI scope

The general workflow first selects the exact Git change scope with
`tools/check-ci-change-scope.py`. A nonempty diff containing only regular
`README.md` or Markdown files below `docs/` can skip the three native and three
recorded-oracle jobs. The small scope job still runs its controls and retains a
source-bound selection report. Other workflows retain their existing triggers.
The portable route selects the required three-platform workflows for a fixed set
of archive, export, inventory and devnet preparation files.
The native-v3 route below keeps all native jobs and selects only the unchanged
recorded-oracle job out of the execution plan.
Full-runtime jobs also retain small source-bound scope-control reports on all
three native platforms. These avoid downloading complete job logs just to
reconcile the new controls' actual test names and outcomes.

This is a work selection, not runtime qualification of the new revision. A
documentation-only successful workflow has no new native tests, binaries or
oracle completion. Keep the last runtime-qualified revision and its evidence
pinned when publishing documentation. The frozen human-review candidate also
keeps its original revision, CI and review scope.

## Conservative decisions

The selector checks the actual checkout, selected event and direct parent
identities. For a pull request, both selected base and feature must match the
test merge's ordered parents. A main push must name the preceding main commit
as a direct parent and use the actual checkout as its feature. Checkout depth
two normally supplies these objects; missing history requires runtime CI.

It reads an explicit two-tree raw diff with NUL framing, rename detection,
external diff and text conversion disabled. Only added, modified or deleted
mode-100644 Markdown files with ordinary ASCII path components are eligible.
Executable modes, links, Git submodules, type changes, unknown records, duplicate
paths and code outside the reviewed file sets require the full runtime jobs.
All workflow or selector/control changes require that full lane. Reserved
Windows names, trailing-dot components and case aliases
also require runtime CI. Empty diffs require runtime CI, including identity-only
history recreations. A rename is considered its actual deletion/addition pair;
both paths must qualify.

The native-v3 route does not change these native-runtime requirements. It has a
separate, conservative output for selecting recorded-oracle work.

The executing helper, controls and workflow must match the selected Git blobs,
allowing only recorded LF-to-CRLF checkout conversion. Git replacement objects
and optional locks are disabled for these reads. Output and source reads have
explicit caps; each Git process has a ten-second deadline. Reports retain the
actual exit, bounded captured prefixes' hashes, observed byte counts, EOF,
truncation, timeout and join observations. Diagnostics are hashed instead of
copied into public reports. Incomplete or failed observations select runtime
CI and retain their failure facts.

If the scope job fails, emits an unknown output or never selects a scope, the
runtime jobs are still required unless the workflow is cancelled. The workflow
publishes `run_runtime=false` only after a complete successful helper command and
strict report validation. Failed scope controls keep the overall workflow
failed even when the runtime jobs subsequently succeed.

The explicit [status check](https://docs.github.com/en/actions/reference/workflows-and-actions/expressions#status-check-functions)
preserves failure fallback while respecting workflow cancellation. A skipped
job's reported success does not mean its tests ran; inspect its actual job and
step records before describing qualification.

## Observed workflow cost by change

These main-push examples use the first completed attempt for each listed
workflow. Elapsed time runs from the earliest workflow creation to the
last completed job, including queue time. Runner time sums active job
durations. Archive bytes come from GitHub's artifact catalog.

| Selected change | Elapsed | Runner time | Listed archives and bytes |
| --- | ---: | ---: | ---: |
| [Documentation](https://github.com/edgepillar/zenon-spv/actions/runs/46152025175/attempts/1) | 15 s | 13 s | 1 / 3,606 |
| [Inventory guide](https://github.com/edgepillar/zenon-spv/actions/runs/46184829162/attempts/1) and [portable inventory checks](https://github.com/edgepillar/zenon-spv/actions/runs/46184829169/attempts/1) | 24 s | 58 s | 4 / 12,642 |
| Replay target manifest [general CI](https://github.com/edgepillar/zenon-spv/actions/runs/46188040493/attempts/1), [export](https://github.com/edgepillar/zenon-spv/actions/runs/46188040478/attempts/1), [transport](https://github.com/edgepillar/zenon-spv/actions/runs/46188040500/attempts/1) and [inventory](https://github.com/edgepillar/zenon-spv/actions/runs/46188040524/attempts/1) | 22 min 11 s | 5,064 s | 49 / 67,652,772 |
| [Native snapshot header comparison](https://github.com/edgepillar/zenon-spv/actions/runs/46193666614/attempts/1) | 24 min 36 s | 5,113 s | 40 / 60,276,289 |

These are individual hosted observations with unknown cache state. The
[local fast test target](../README.md#build) uses a separately selected native
subset. Its cold and warm build-cache measurements are recorded in
[PR #470](https://github.com/edgepillar/zenon-spv/pull/470).

### macOS capacity

Since `69bf777` (2 December 2026), every push to `main` runs full
qualification whatever scope the selector chooses, so each `main` commit has
its own runtime evidence. The documentation row above predates that rule:
a documentation-only merge now costs a full run.

The account runs at most five macOS jobs at once, and that limit, not
runner supply, sets the macOS queue. A full run uses two macOS jobs: the
native platform job, about 26 minutes, and the darwin recorded oracles, about
12 minutes. The core route uses one macOS job of about 6 minutes, and each
portable workflow change adds one more. To keep the queue short:

- merge several reviewed pull requests locally and push them together, so
  only the final `main` head runs;
- a newer push to a pull request cancels that pull request's older run;
  pushes to `main` are never cancelled;
- prefer changes the core route accepts when a change is that narrow.

Hosted macOS arm64 runners did not take a trial job within GitHub's capacity
limits ([#557](https://github.com/edgepillar/zenon-spv/pull/557)), so native
macOS qualification stays on the Intel image.

## Documentation links

The separate [`doc-links`](../.github/workflows/doc-links.yml) workflow runs on
Linux when a Markdown file or the checker changes. It runs
`tools/check-doc-links.py`, which checks every relative link in tracked
Markdown files: the target file or directory must exist, and an anchor into a
Markdown file must name one of its headings or an explicit `<a id>`. Absolute
URLs and fenced code are not checked. The historical review findings keep
their original editor-style `file:line` links and are skipped. Run it locally
before pushing a documentation change:

```sh
python3 tools/check-doc-links.py
```

The workflow uses no macOS or Windows runner, so it does not add to the
[macOS queue](#macos-capacity).

## Runtime evidence uploads

An individual artifact upload failure leaves subsequent independent checks and
uploads enabled in the native and recorded-oracle jobs. After a failed
upload, the same job waits ten seconds and makes one more upload from the
existing files. Both attempts use the same artifact name without overwrite.
The retry requires files and a completed upload receipt. An unresolved
failure still fails the job at its final upload check. A cancelled job
does not retry. Keep the original error and completed artifact IDs for
the specific run and attempt. The scope job keeps its full-runtime fallback.

If the service created the original artifact but did not acknowledge it,
the retry may report an artifact name conflict. The original is kept and
the job still reports the unresolved upload. A retry resends the artifact
within the job without rerunning any test or build.

On main at `d72d14fb0d4f3aa0bbad229ffe17fd5e31956c1c`, two macOS artifact
creation calls reported `ENOTFOUND` and six expected archives were missing.
The macOS root suite had completed before the upload failures. This is an
observed CI transport failure, separate from the subsequent unexecuted checks.
[Original main attempt](https://github.com/edgepillar/zenon-spv/actions/runs/44779488024/attempts/1)

On PR #428 at `fa2ffe0abd90e5ee7ee71cb6ce68029e59f3acd8`, the macOS
core Init and Stop archive was missing after the same DNS error. The
job continued through the remaining checks and was marked failed at the
upload gate. [Original PR attempt](https://github.com/edgepillar/zenon-spv/actions/runs/44852618386/attempts/1)

## Portable tool changes

The `PORTABLE_WORKFLOWS_ONLY` route selects the union of the three-platform
workflows required by modifications to the following existing mode-100644
files. Regular Markdown may accompany the changes.

| Directory | Reviewed files | Required workflow |
| --- | --- | --- |
| `tools/ledger-transport` | `archive_index.py`, `archive_index_test.py`, `archive_tail.py`, `archive_tail_test.py`, `transport_test.py`, `README.md`, `THIRD_PARTY_NOTICES` | `ledger-transport.yml` |
| `tools/ledger-transport` | `transport.py` | `ledger-transport.yml`, `ledger-export.yml`, and `ledger-inventory.yml` |
| `tools/ledger-export` | `inventory_completed_export.py`, `inventory_completed_export_test.py`, `README.md` | `ledger-export.yml` |
| `tools/ledger-inventory` | `churn.py`, `inventory_test.py`, `README.md` | `ledger-inventory.yml` |
| `tools/owned-devnet-query` | `engine_test.py`, `images_test.py`, `inputs.py`, `inputs_test.py`, `capture_test.py`, `review.py`, `review_test.py`, `README.md` | `owned-devnet-query.yml` |
| `tools/owned-devnet-query` | `engine.py`, `node_diagnostics.py`, `node_diagnostics_test.py`, `node_file_logs.py`, `node_file_logs_test.py` | `owned-devnet-query.yml` |
| `tools/gen-state-root-vectors` | `first-insertion-catchup_test.go.txt`, `first-insertion-cpu_test.go.txt`, `first-insertion-export_test.go.txt`, `qualify_first_insertion.py`, `qualify_first_insertion_test.py` | `first-insertion-catchup.yml` |

The compiled export controls and the replay target check also consume
`transport.py`. A reviewed change to that module selects all three workflows.
The inventory workflow runs the existing Python controls on Linux, macOS and
Windows. Each platform uploads one source-bound report with the executed test
names, checkout, tree, workflow attempt and exact dependency bytes. The core
`inventory.py` and shared `snapshot_projection.py` require full CI. The
exporter and inventory replay share the projector, and the native header
binding controls consume its reports. Installing or editing the inventory
workflow also requires full CI.

The selector pins each of these five workflows by size and SHA-256 in
`PORTABLE_WORKFLOWS`, and `ci.yml` repeats the pins. After reviewing an edit
to one of them, run `python3 -I -B tools/refresh-portable-workflow-pins.py` to
update both copies from the LF bytes Git stores; `--check` reports stale pins
without writing. The tool changes no other text.
`docs/state-root-r1-intake.md` adds `ledger-transport.yml` when part of a portable
diff. `docs/first-insertion-catchup.md` adds `first-insertion-catchup.yml` in the
same way. The general `docs/native-roadmap.md` is an evidence metadata input, not a
transport execution dependency: its changes alone do not trigger that workflow
or add it to the portable workflow union. Transport code, the intake contract,
the inventory dependency, the transport workflow and license changes retain
their dedicated triggers. When transport work does run, its evidence still pins
the roadmap bytes at that exact checkout. The preparation workflow
runs its portable controls on these events. The separate manual fixture
experiment has its own dispatch and evidence requirements.

A pull request must have the selected base as the feature commit's sole parent
and identical feature and test-merge trees. A push must name its first parent
as the preceding main head. This binds the selected diff to the GitHub event
that triggers the required workflows. The 256-record limit includes Markdown.
Additions or deletions of the listed tool files, mode changes, a native change
in the same diff, and unknown or incomplete observations select the full lane.

The selector binds the exact workflow bytes in the selected base, checkout and
working file for each required workflow. One SHA-256 covers the remaining
non-document Git tree, including the general and dedicated workflows, the
dispatch controller, query profile, test driver, and all other dependencies.
It excludes only regular Markdown, the reviewed files in the table, and the
selector/control pair. An already integrated change to a reviewed file in one
group leaves the closure stable for an eligible change in another group.
The closure hashes the sorted raw `git ls-tree -r -z --full-tree` records with
their trailing NULs. The tree is capped at 2 MiB and 8,192 records.

Any new dependency across these workflows requires reviewing the path triggers,
workflow mapping and closure in full CI. Changes outside the reviewed set
invalidate the pin. Updating the policy itself selects full CI. The historical
archive, preparation and R1 routes keep their original v2, v4 and v5 reports.

The v6 report includes the event tree, selected paths, exact workflow union,
source and closure pins, and the complete Git command receipts. Before accepting
an eligible PR or main push, verify each required workflow's actual Linux,
macOS and Windows job and exact-source artifacts. Skipped general jobs produce
no native binary or oracle evidence. Keep their latest separately qualified
source revisions explicit.

### Portable closure refresh

The portable dependency tree at `f2d26c950b99a206c66eaf76a15577a997cbd6cc`
contains 1,204 records and 123,386 bytes. Its SHA-256 is
`7ba366cf846f7b08c96dd176421acee045d92e53e378176cf114361d6ecd6bda`.
Thirty dependency records changed since the previous pin, covering native
verification and tests, paired recorded-oracle jobs, and owned fixture evidence.
All four dedicated workflow byte pins match this tree. The selector update
requires full CI. An eligible reader edit still needs its three-platform
preparation run and exact-source artifacts.

The closed-opening diagnostic updates four records in the portable
dependency tree. The resulting tree at `4e0bd84583f69a9bbc11c9c0c73a5409dff888ac`
contains 1,204 records and 123,386 bytes with SHA-256
`0f591205a183a3decf1e4fb19fdcb950e6d80936a88f227311568bf96275dcae`.
The runner change selects full CI and includes the corresponding fingerprint
update for subsequent eligible edits.

### First-insertion catch-up controls

The five files are execution inputs to the dedicated workflow alone. It tests
the qualifier and runs the unsigned point-catch-up controls against the pinned
reference node on Linux, macOS and Windows. Its Linux job also compares CPU
limits. The pinned closure includes the shared `qualify_closed_parent_oracle.py`,
`.gitattributes`, and the workflow itself. A change to any of them selects the
full lane. The dedicated workflow's reports cover the runs and probes they record.

### Owned node diagnostic changes

The five additional files in the table implement the owned node engine and its
optional diagnostic readers, with their matching controls. Their callers are
the owned runner and retained-result reviewer. The general native and recorded
oracle entrypoints do not import them. The preparation workflow discovers all
owned `*_test.py` modules and pins every Python source before and after testing
on Linux, macOS and Windows. It keeps each platform's actual outcomes and skip
ledger; a successful selection report alone is insufficient.

This is an explicit existing-file set. The dispatch controller, command recorder,
RPC client, source intake, query checks, control driver and contract/profile JSON
remain outside it and inside the remaining-tree closure. Their changes, new
files, workflow changes, links, file-mode changes or mixed native changes require
the full runtime lane. Both the selector and executing workflow guard check the
same reviewed set and exact required preparation workflow.

The prior [diagnostic CI run](https://github.com/edgepillar/zenon-spv/actions/runs/43665684066)
at feature `73879611387ae4921de449a971e4b9321dd2f117` provides the cost motivation:
its seven general jobs used 6,140 summed runner-seconds and a 2,102-second
executed-job window, with 60,079,359 compressed artifact bytes. The macOS native
job took 2,089 seconds. These are that run's observations, excluding queue time;
they are not a controlled benchmark or a promise about a future selected route.
The policy change itself still requires full CI. A later eligible event needs
its own scope, skipped-job and three-platform preparation artifact qualification
before reporting measured savings.

No native executable or recorded-oracle completion is produced by skipped
general jobs. Keep their qualified revisions and original evidence explicit.
The manual fixture job is unchanged, does not run for an ordinary push or PR,
and still needs separate source-specific execution permission. This selection
does not satisfy an actual accepted-header/BatchEntry consumer gate, change
readiness or resource limits, or create network/state-value authority.

## Costs and verification limits

The selector writes only one small JSON report through the workflow's ordinary
temporary output redirection. It creates no Git checkout, database, large
fixture, archive or native binary. Bounded stream controls use short owned Python
processes. Local qualification uses the private task storage agreements.

The first helper/workflow change itself requires full runtime CI. The same
scope controls run in Linux, macOS Intel and Windows native jobs on that path.
A later real documentation-only PR and its main push must separately show the
scope decision, actual skipped job records and small artifact qualification
before claiming a measured reduction in native execution or archive transport.
No projected savings are representative node or consumer performance evidence.

### Planning-only transport trigger qualification

The trigger adjustment is qualified at
[`21a33fa66d52a26f16aad146f3277cf329bfed51`](https://github.com/edgepillar/zenon-spv/commit/21a33fa66d52a26f16aad146f3277cf329bfed51).
Its [PR general CI](https://github.com/edgepillar/zenon-spv/actions/runs/43491116602)
and [main general CI](https://github.com/edgepillar/zenon-spv/actions/runs/43499704633)
each passed all seven jobs, including the 64 scope controls on the native
platforms. Its [PR transport CI](https://github.com/edgepillar/zenon-spv/actions/runs/43491116626)
and [main transport CI](https://github.com/edgepillar/zenon-spv/actions/runs/43499705146)
each passed 81 controls on Linux, macOS Intel and Windows.

Reconciliation covers 43 archives and 21 native binary bindings per context:
44 primary archives in total, plus integrity/source readback of the remaining
42 supplemental archives. The new source revisions used their own runs;
unchanged native input bytes did not transfer earlier CI qualification.
The frozen human-review candidate and selected consumer pins remain separate.

This qualifies the policy implementation. A later planning-only update still
needs its actual source-bound scope report, provider job records and artifact
checks. A successful documentation-only run provides no new native binary or
selected-network consumer result.

### Earlier documentation route observations

The real [documentation PR #284](https://github.com/edgepillar/zenon-spv/pull/284)
and its actual main push now have separately reconciled scope decisions,
all six Git stdout hashes, provider-skipped job records and archive digests:

| Selected general run | Executed jobs | General archives | Archive bytes | Observed execution window, seconds |
| --- | ---: | ---: | ---: | ---: |
| [Full work-selection implementation](https://github.com/edgepillar/zenon-spv/actions/runs/40484050738) | 7 | 28 | 93,364,188 | 1,623 |
| [Documentation PR](https://github.com/edgepillar/zenon-spv/actions/runs/40489194703) | 1 | 1 | 2,834 | 12 |
| [Documentation main](https://github.com/edgepillar/zenon-spv/actions/runs/40491001414) | 1 | 1 | 2,801 | 9 |

The window spans the earliest started to latest completed executed job; it
excludes queue time. Each documentation run executed only Change scope and had
three provider-skipped group records with zero steps; these were not six expanded
matrix job executions. No native executable or Go/oracle job was produced by
that general workflow. The separately triggered transport workflow still ran on
all three platforms; all four actual archives per documentation context were
qualified. Their costs are outside this general-workflow table.

These are different observed work selections, not a controlled performance
benchmark, production resource budget or measured APFS reclaim. No protected
evidence was deleted. The documentation route itself confers no native runtime
qualification. That historical experiment kept
`bc0be26d76dd07d297dfdf5b00768d23527e49f5` as its then-qualified runtime baseline
in the [review ledger](review-candidate-changes.md). Its original records retain
that meaning.

The independent archive-route adoption is fully runtime-qualified at
[`722990a07f1523e792b917b83644bba40806aa6e`](https://github.com/edgepillar/zenon-spv/commit/722990a07f1523e792b917b83644bba40806aa6e),
through separate [PR CI](https://github.com/edgepillar/zenon-spv/actions/runs/41602430674)
and [main CI](https://github.com/edgepillar/zenon-spv/actions/runs/41606398665).
Each context passed all seven scheduled jobs, qualified all 37 archives and
21 native binary bindings, and reconciled four scope reports with 52 controls
each. These are mechanical source/runtime observations; independent review,
network activation and authenticated distribution remain separate gates.

Historical v2 route observations retain that source, run and attempt scope.
The three preparation jobs on PR #350's corrected revision used 59
runner-seconds and produced 6,264 archive bytes. That integration also ran
the full general workflow. [Preparation run](https://github.com/edgepillar/zenon-spv/actions/runs/42569815072)
and [general CI](https://github.com/edgepillar/zenon-spv/actions/runs/42569815071)
retain the original job and artifact records.

Measure v6 on an eligible PR and its main push after qualifying the policy.
The closure pin selects work. The actual runs establish cost and completion.

## Native v3 leaves and recorded oracles

`NATIVE_RUNTIME_ONLY` can select the three recorded-oracle jobs out only for
mode-100644 **modifications** to these ten existing files below
`internal/verify/`, optionally mixed with regular documentation changes:

- `experimental_v3_state.go`, `experimental_v3_profile.go`,
  `experimental_v3_file.go` and `experimental_v3_checkpoint.go`;
- their four matching `_test.go` files, plus `experimental_v3_workflow_test.go`
  and `experimental_v3_retention_test.go`.

This does not classify the whole Go directory. Added/deleted files, other Go
files, Python controls, JSON data, modules, workflows, modes and mixed portable
changes require both native and recorded-oracle jobs. The native jobs still run
the full root Go suite and their existing conformance, compiled consumer,
platform and artifact steps at the new source revision. The general workflow's
other triggers are unchanged.

The selected recorded-oracle job has 33 Python commands. Its source-bound
inventory includes the target-hex, complete-graph, child-resource and retention
wrappers. Those commands replay the research module's pinned original-node
bytes and synthetic recordings; they do not build or execute the ten native
v3 Go leaves. Research `go.mod`, Go harnesses and `.go.txt` files are distinct
inputs and remain inside the closure, along with all Python helpers and data.
Independent byte checks in the native job are not moved out or skipped.

The new `oracle_closure` SHA-256 covers every Git tree record except regular
documentation, these ten leaves and the selector/control pair. It includes the
general workflow, other workflows, all other native sources, research sources,
wrappers and fixtures. The same bounded tree framing, modes, duplicate checks
and deterministic NUL-terminated record encoding used by the portable route
apply. A changed dependency, new file or unexpected mode changes the pin and
restores the complete lane until an explicit dependency review. The v3 pin
remains at its separately reviewed dependency snapshot.

An eligible report uses `zenon-ci-change-scope/v3`, seven complete Git command
receipts, the exact source pins, reviewed modified paths and closure facts. It
keeps `run_runtime=true` and selects `run_recorded_oracles=false`. Existing v1
and v2 report schemas retain their original meaning. The actual workflow output
guard validates the v3 decision before writing the separate literal output.
Unknown, failed, absent or incomplete scope observations keep both lanes
required; controls also exercise that guard and verify the native job conditions.

Skipping the recorded job supplies no new oracle execution or oracle artifact.
Retain the last source-pinned oracle completion separately and qualify every
new native source/run/platform artifact. The selector and workflow change
itself requires the full seven-job lane. A later actual eligible PR and main
push need separate reconciliation of source scope, skipped provider records,
native results and artifacts before claiming measured savings. Fewer selected
jobs are not a controlled wall-time benchmark, node resource measurement,
independent review or network/state-value acceptance.

### Paired owned-input renewal

The explicit owned-input renewal request schedules the closed-parent workflow
at the same source as the existing general workflow. The request remains a
runtime dependency. It is outside both narrow change-scope file sets, so a
renewal runs the complete general lane and has its own original CI artifacts.

Relative to `ec2f07e4e5411cedfc74b9f77576b7f7550c00dd`, the two edited
workflow files, the renewal request and the two retention selector files
change five records in both closures. The portable closure contains 1,195
records and 122,422 bytes with digest
`dbbb683a47ad61c72568b1abca132c962ac6dc9e123e2b9a025b2489a9d8c77c`. The
recorded-oracle closure contains 1,214 records and 124,260 bytes with digest
`4b6971bfb7c952a22ac77cd98ce4959081a46581cb3248f65878717716e88b59`.
The reviewed leaf sets and the recorded-oracle job definition retain the same
coverage.

### Renewed owned BatchEntry selection

The reviewed source closure moves from `58e03fa9ff58a752cfd1718245b31cba73dde473` to the
reference-gas contract that selects the renewed main Linux pair and the
bounded runner that preserves nonaccepting query evidence. This change runs
the full general and owned-preparation workflows. The independent native and
portable selection rules retain the same coverage.

The portable closure contains 1,196 records and 122,538 bytes
with digest `631cad1d5bd788a1a1da5828ee38a77d10cf47c1f489c180baaeea5046d2df8f`.
The recorded-oracle closure contains 1,215 records and 124,376 bytes
with digest `17d736f154163aaa5d018e640c4773f6c51f58ba261ee32803757f814dba40f7`.

The 30-second timeout applies to two installed Go `test2json` helpers used by
the offline pilot's native tests. In the initial Windows CI run for this PR,
both controls failed near their prior 10-second limit (10.64 and 10.32
seconds). The original failed roots and timings remain in the first attempt's
[general CI record](https://github.com/edgepillar/zenon-spv/actions/runs/44769740235).

### Ledger replay inventory workflow

The installation uses the projected replay from
[PR #456](https://github.com/edgepillar/zenon-spv/pull/456) and runs full CI.
Later eligible changes to the three inventory files use the source-bound
inventory reports on Linux, macOS and Windows. The workflow pins the shared
parser and projector as dependencies. Changes to either dependency use the
full runtime route and its native header binding checks.

| Closure | Entries | Encoded bytes | SHA-256 |
| --- | ---: | ---: | --- |
| Native v3 | 1224 | 125316 | `ef84071adfa6adb4aacf1e00755243723d739a115d7ea0968f88e46b8fc89d8d` |
| Portable tools | 1202 | 123213 | `827507670c2d7a1f3650a464711d7c0cd1de2b9ffe4330af42ca6233072dd6b2` |

### Replayed target manifest verification

The replay can check the emitted bytes against a selected target manifest.
The inventory workflow pins the shared transport module used by this check.
A later eligible transport-module change selects transport, exporter, and
inventory workflows together. This policy update uses full runtime CI.

| Closure | Entries | Encoded bytes | SHA-256 |
| --- | ---: | ---: | --- |
| Native v3 | 1224 | 125316 | `31f63c0ffde043f6629186a050906b4d1a3abf8181717ede08ae94ea2ff4ef11` |
| Portable tools | 1202 | 123213 | `cb79f77b6f9e57e28a7d09d55015b2b023c8b90ad0a9a1a5fadae28066847097` |
