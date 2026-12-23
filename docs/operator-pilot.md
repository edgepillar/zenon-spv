# Read-only operator pilot

This workflow connects the shipped commands into a bounded native-client
experiment: select trust inputs, record settings, initialize state, advance
and restart watch, collect account evidence, and query a retained window.
Network operations are read-only. Local state and report files are written;
there is no wallet, signing, transaction submission, or balance-proof step.

Executable conformance cases are `TestCompiledPinnedOperatorWorkflow` for
trust-input pinning and `TestCompiledRetentionDepthWorkflow` for explicit K.
Run it without public-network access using cached Go dependencies:

```sh
go test -count=1 -run '^TestCompiledPinnedOperatorWorkflow$' ./internal/conformance
go run ./tools/offline-pilot > ../offline-pilot.json
```

The [offline report](offline-pilot.md) records exact source inputs, tested
binary hashes, scenarios, and skips on native Linux, macOS, and Windows CI.
That is synthetic integration evidence. The following operator procedure
still requires independently selected network trust inputs.

## Keep each selection unique

Every verifier trust, input, policy and execution option must occur at most
once. This includes `--genesis-config`, `--protocol-profile`, `--schedule`,
`--window`, `--retain-headers`, `--state` and `--retained-only`, plus watch's
peer, quorum, timing, batch and `--once` selections. Identical repeats and mixed
single/double-dash or equals spellings are refused with exit 64 before files,
writer locks or RPC. The first value is preserved; a later value cannot turn
off a selected read-only query or change a one-tick watch into a continuous loop.
Use one explicit reviewed value when changing a selection. `--expect-context`
keeps its existing single-pin contract; `--json` and `--show-context` retain
ordinary presentation semantics.

Duplicate and numeric/boolean conversion diagnostics contain fixed option
names, without supplied values. Verification and inspection retain their JSON
argument-error framing; watch emits its fixed usage diagnostic and no event.
`TestCompiledVerifierSelectionGuards` runs 265 selected refusal controls and
two ordinary configuration controls against a compiled verifier in each native
CI job. It checks zero loopback requests, no created input/lock files and no
private values in output. Existing node-derived retained-query tests cover
single-selection proof behavior. These invocation controls authenticate neither
trust origins nor activation, canonicality, finality, freshness or state values.

## Prepare inputs and records

Use a protected local directory whose state and companion lock files other
users cannot replace. Preserve it between runs. Never use a downloaded state
file merely because its internal signatures validate: retained-state and
evicted-history provenance remain trusted. See [writer ownership](state-writer-locks.md).

Prepare and retain these inputs privately:

| Input | Operator decision |
| --- | --- |
| `anchor.json` | Explicit chain ID, positive height, and nonzero hash with independently established provenance. See [anchor configuration](anchor-configuration.md). |
| `activation.json` | Exact anchor-bound version rules, coverage end, and source evidence. Do not infer activation from the presence of v2 bytes. See [profiles](header-versions.md). |
| `producers.json` | Valid operator-attested schedule covering initialization, retained headers, and planned watch heights. Peer-derived schedules are still attestations, not authenticated election results. |
| Peer selection | Explicit endpoints and agreement threshold; record operator assumptions privately. Distinct URLs do not establish independent peers. |
| Query targets | Expected account-header/segment identities and required guarantees. A successful report for another target is insufficient. |

The procedure deliberately requires a schedule and profile. Outside this pilot,
a legacy v1 experiment can omit either only as a deliberate change in trust policy,
followed by reviewing and recording a new context. A profile must match
persisted state exactly, including its private source label. Extending a
profile requires a new state built from a trusted anchor; fingerprint equality
does not override state compatibility checks.

Record the source revision, toolchain/dependency provenance, build commands,
and binary hashes. `version --json` describes embedded metadata, which can
be unknown or forged; it is not a hash or signed release attestation. Avoid
publishing raw Git status, build logs, environment values, or filesystem paths.
Keep source/binary identity separately from the verification-context pin.

### Trial inputs from public nodes

To see the workflow run before you select trusted inputs, make all three files
from two public mainnet nodes. This trial shows only that the commands work on
live data. An anchor and a schedule taken from the nodes being checked say
nothing about which chain is right, so never keep the trial state for real use.

The commands need Go, `curl` and `jq`. Start a new shell in the repository root,
because `set -e` ends the shell at the first error. On macOS start it with `zsh -f`,
because the old `bash` of macOS garbles long pasted blocks. Use `bash` elsewhere.

First build the programs and select the nodes:

```bash
set -euo pipefail
umask 077
EXE=$(go env GOEXE)
go build -trimpath -o "zenon-spv$EXE" ./cmd/zenon-spv
go build -trimpath -o "fetch-bundle$EXE" ./cmd/fetch-bundle
SPV="$PWD/zenon-spv$EXE" FETCH="$PWD/fetch-bundle$EXE"
PRIVATE=$(mktemp -d)
RECORDS="$PRIVATE/records" QUORUM=2 SEED_COUNT=200
PEERS=https://my.hc1node.com:35997,https://node.zenonhub.io:35997
rpc() {
  curl -sS -H 'content-type: application/json' "${PEERS%%,*}" \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ledger.$1\",\"params\":[$2]}"
}
```

Then pick a recent account block and the momentum that contains it. The filter leaves
out the blocks of the built-in contracts, because they carry no signature:

```bash
FRONTIER=$(rpc getFrontierMomentum "" | jq -er .result.height)
TARGET=$(rpc getMomentumsByHeight "$((FRONTIER - 1000)),850" | jq -er '[.result.list[]
  | .height as $momentum | .content[]?
  | select(.address | startswith("z1qxemdeddedx") | not)
  | "\($momentum) \(.address):\(.height)"] | last')
MOMENTUM=${TARGET%% *} SEGMENTS=${TARGET#* }
echo "target $SEGMENTS in momentum $MOMENTUM"
```

Take the anchor 201 momentums before the target, and cover 99 momentums after it. A
warning about fewer than 3 peers is expected here:

```bash
"$FETCH" --peers "$PEERS" --height $((MOMENTUM + 99)) --count 300 \
  --checkpoint "$PRIVATE/anchor.json" > /dev/null
ANCHOR_HEIGHT=$(jq -er .height "$PRIVATE/anchor.json")
jq '{version: 1, anchor: ., valid_through: (.height + 100000), v2_from_height: 0,
  source: "trial: public nodes returned version 1 momentums"}' \
  "$PRIVATE/anchor.json" > "$PRIVATE/activation.json"
go run ./tools/derive-producer-schedule --peers "$PEERS" \
  --from $((ANCHOR_HEIGHT + 1)) --through $((ANCHOR_HEIGHT + 300)) \
  --out "$PRIVATE/producers.json"
echo "inputs in $PRIVATE"
```

Now every variable is set. In the same shell, run the blocks of the next three
sections in their order: [initialize](#initialize-with-pinned-settings),
[advance and inspect](#advance-restart-and-inspect) and
[collect and verify](#collect-and-verify-a-retained-target). You can skip the optional
`python3` block. Each command prints its name and exit code, and the last block shows
the result. The schedule ends 300 momentums after the anchor, so `watch` refuses later
headers. A program that follows the chain without an end uses
[known producers](producer-set-verification.md#11-known-producers) instead. The same
shell can then try the
[query consumer](query-report-consumer.md#try-it-on-the-trial-report) on this
report. Delete `$PRIVATE` when you finish.

If the shell ends early, its last lines name the command that failed and the files with
its output. The [reason codes](verification-reports.md#reason-codes) explain a report
that is not `ACCEPT`. If a node did not answer in time, start again in a new shell.

To check a block of your own, start again and replace the second block, the one that
picks the target, by this one. The block must be at least 100 momentums old. In
December 2026 that was about 25 minutes, because mainnet missed some of its
10-second slots.

```bash
SEGMENTS=z1ADDRESS:HEIGHT
MOMENTUM=$(rpc getAccountBlocksByHeight "\"${SEGMENTS%:*}\",${SEGMENTS#*:},1" | jq -er \
  '.result.list[0].confirmationDetail.momentumHeight // error("no such confirmed block")')
```

The programs from a
[release archive](https://github.com/edgepillar/zenon-spv/releases) work too. Set
`SPV` and `FETCH` to them, on Windows with the `.exe` ending. Run the archive's
`derive-producer-schedule` instead of `go run`. Stay in a checkout, because the first
block of the next section records its Git revision. On macOS, download the archive
[with `gh` or `curl`](release-attestations.md#download-on-macos), not with a
browser.

## Initialize with pinned settings

The examples below use `jq` and run in Bash (including Git Bash on Windows) or zsh. Build
both programs from the selected source, for example with `go build -trimpath
-o zenon-spv ./cmd/zenon-spv` and a separate equivalent build for `fetch-bundle`.
On Windows use the `.exe` output names. Set these variables privately before
running the commands; do not enable shell tracing:

- `SPV` and `FETCH`: paths to the chosen executables.
- `PRIVATE`: an existing protected input/state/evidence directory containing
  the three reviewed JSON files above.
- `RECORDS`: a new directory for this run's reports; use a different directory
  for the next run so evidence is not overwritten.
- `PEERS`: comma-separated endpoints; `QUORUM`: the chosen threshold.
- `SEED_COUNT`: a bounded number of initial headers, at least the selected
  window's startup requirement and within profile/schedule coverage.

`record` saves the output of a command and its real exit status side by side. The raw
stderr stays in the private directory:

```bash
set -euo pipefail
umask 077
mkdir "$RECORDS"
PRIVATE_RUN=$(mktemp -d "$PRIVATE/run.XXXXXXXX")
git rev-parse HEAD > "$RECORDS/source-revision.txt"
git status --porcelain=v1 > "$PRIVATE_RUN/build-status.txt"
record() {
  local name=$1 code=0
  shift
  "$@" > "$RECORDS/$name" 2> "$PRIVATE_RUN/$name.stderr" || code=$?
  printf '%s\n' "$code" > "$RECORDS/$name.exit"
  echo "$name: exit $code"
  [ "$code" = 0 ] || echo "see $RECORDS/$name and $PRIVATE_RUN/$name.stderr"
  return "$code"
}
```

Record the programs and the settings, and take the pin from them:

```bash
record zenon-build.json "$SPV" version --json
record collector-build.json "$FETCH" version --json

CONFIG=(--genesis-config "$PRIVATE/anchor.json"
        --protocol-profile "$PRIVATE/activation.json"
        --schedule "$PRIVATE/producers.json" --window low --retain-headers 256)
record config.json "$SPV" inspect-config "${CONFIG[@]}" --json
PIN=$(jq -er 'select(.schema_version == 1 and .status == "configured" and .exit_code == 0 and .error == null)
  | .verification_context | select(.schema_version == 2 and .policy.retain_headers == 256 and .fingerprint_status == "available")
  | .fingerprint | select(test("^[0-9a-f]{64}$"))' "$RECORDS/config.json")
printf '%s\n' "$PIN" > "$RECORDS/context-pin.txt"
```

Review the context's anchor, capacity, depth/resource limits, profile range and v2
boundary, required producer mode, schedule hash, and applicable checkpoints.
Store the approved pin with the protected run records. On resume use that
saved pin; regenerating it from edited files would bless the drift being
checked. Inspecting configuration does not establish input provenance or
schedule coverage for a particular candidate height.

For example, record executable SHA-256 values without including local paths
(Python 3 is only needed for this optional hashing command):

```bash
python3 - "$SPV" "$FETCH" > "$RECORDS/binaries.json" <<'PY'
import hashlib, json, sys
digests = {}
for name, path in zip(("zenon-spv", "fetch-bundle"), sys.argv[1:]):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    digests[name] = digest.hexdigest()
print(json.dumps({"schema_version": 1, "sha256": digests}))
PY
```

Collect the initial consecutive headers immediately after the approved anchor.
The collector reads the preceding anchor as well; do not export its observation
as a new trusted checkpoint. The verifier checks the candidate against the
independently selected anchor. Keep the collection diagnostics private. The first
initialization must use a new state path, because resuming is a separate step.

```bash
if [ -e "$PRIVATE/state.json" ]; then echo "$PRIVATE/state.json exists already"; false; fi
ANCHOR_HEIGHT=$(jq -er '.height' "$PRIVATE/anchor.json")
SEED_END=$((ANCHOR_HEIGHT + SEED_COUNT))
"$FETCH" --peers "$PEERS" --quorum "$QUORUM" \
  --height "$SEED_END" --count "$SEED_COUNT" --out "$PRIVATE_RUN/seed.json" \
  2>&1 | tee "$PRIVATE_RUN/seed-collection.txt"
COMMON=("${CONFIG[@]}" --expect-context "$PIN" --state "$PRIVATE/state.json")
record initialized.json "$SPV" verify-headers "${COMMON[@]}" --json "$PRIVATE_RUN/seed.json"
```

Require process exit 0, report `outcome: "ACCEPT"`, `error: null`,
`persistence: "saved"`, the expected tip, and the reviewed context fingerprint.
Inspect the header result's guarantees and trust assumptions. Initial header
ACCEPT does not yet establish inclusion or depth for an account target.

## Advance, restart, and inspect

This example selects K=256 and W=6. It uses state schema 3 and context schema
2; keep the explicit retention option on restart. Review the actual header
count/range before querying: increasing K cannot recover evicted headers.
See [retention policy](retention-policy.md). Before trust-input renewal, follow
the [lifecycle procedure](trust-input-lifecycle.md), preserving the prior inputs,
pin, state snapshot, and failure records.

```bash
record watch-1.jsonl "$SPV" watch "${COMMON[@]}" --json --once \
  --peers "$PEERS" --quorum "$QUORUM" --safety-margin 6 --batch-size 60
```

`--once` attempts one bounded tick; it does not run until fully synchronized.
Exit 0 can mean `advanced` to a partial batch or `caught_up` relative to these
peers. Check the complete `started` and tick events, target/tip, settings,
context, verification, and persistence fields. `advanced` requires accepted
header verification and a completed save; `caught_up` verifies no new batch.
A save/output/lock-release error takes precedence over an accepted outcome.
After ambiguous persistence or output failure, inspect the protected state
before deciding what to do next; do not infer the saved tip from a partial log.

To restart in a new shell, restore the same executable/input paths and explicit
`CONFIG` selection, load `PIN` from the previous `context-pin.txt`, reconstruct
`COMMON`, and run another `watch --once` into a new run directory. This is a new
process loading trusted local state; it must pass the same pin and retained
authorization checks. Use continuous `watch` only when ongoing polling is
intended; its JSON stream and termination rules are in [watch events](watch-events.md).

```bash
record state.json "$SPV" inspect-state "${COMMON[@]}" --json
```

Inspection should exit 0 with `status: "inspected"` and `persistence: "read_only"`.
It describes the effective retained/depth-eligible range without RPC, proof
verification, or state writes. Missing/empty state exits 2. A context mismatch
exits 70; malformed/empty pins exit 64. Never fix a mismatch by dropping the pin
or schedule. Identify the changed setting and deliberately select the intended
configuration. Some state/profile failures occur before the pin check.

## Collect and verify a retained target

Select `SEGMENTS` privately, using `z1ADDRESS:START-END` or a comma-separated
list. Ensure the commitments required by those blocks are in the inspected
window and satisfy its depth policy. Save the expected target identities
independently of the collected bundle.

```bash
TIP=$(jq -er '.retained_window.tip.height' "$RECORDS/state.json")
OLDEST=$(jq -er '.retained_window.oldest.height' "$RECORDS/state.json")
QUERY_COUNT=$((TIP - OLDEST + 1))
"$FETCH" --peers "$PEERS" --quorum "$QUORUM" \
  --height "$TIP" --count "$QUERY_COUNT" --proof-only --segments "$SEGMENTS" \
  --out "$PRIVATE_RUN/candidate.json" 2>&1 | tee "$PRIVATE_RUN/query-collection.txt"
record commitments.json "$SPV" verify-commitment "${COMMON[@]}" \
  --json --retained-only "$PRIVATE_RUN/candidate.json"
record segments.json "$SPV" verify-segment "${COMMON[@]}" \
  --json --retained-only "$PRIVATE_RUN/candidate.json"
```

Show the outcome and what was proven for each block:

```bash
jq -r '.outcome, (.results[] | "proven: \(.proven | join(", "))")' "$RECORDS/segments.json"
```

In the trial this prints `ACCEPT` and one line with `CONTENT_INCLUSION` and
`SIGNATURE_AUTHENTICITY`.

Collection includes one predecessor header for its own bundle construction;
the proof-only output has no headers and cannot export a checkpoint.
Collector success means evidence was collected, not verified. The retained
queries perform no RPC or state write. If a running writer advances far enough
to evict the target, the query can refuse; inspect/reselect explicitly.

Require the actual exit status, complete JSON schema/command identity,
`mode: "retained_only"`, `persistence: "read_only"`, `error: null`, expected
context/tip, exact target references, and each required result's `proven`
guarantees. Top-level ACCEPT alone is insufficient. Targets outside retained
coverage/depth must not be treated as absent or zero. `verify-state-value`
continues to REFUSE because no accepting state-root proof exists.

The [reference query consumer](query-report-consumer.md) automates these checks
for the entire commitment or segment batch. Prepare its private expectations
from the approved pin and independently selected tip/targets, then supply the
actual query exit status recorded above. It refuses a nonzero process exit
even if the diagnostic contains ACCEPT. This prepares the local consumption
step; the selected observer still needs a trusted file channel, independently
selected network inputs and review before a controlled network pilot.

The selected [block observer](block-observer.md) connects the query and consumer
processes into one bounded local application check. It requires explicit binary
hashes, every selected trust/state setting, K/W, the approved context pin and
independently prepared expectations. Local file mode makes no RPC requests.
Its explicit single-RPC mode can replace the separate collection step: supply
the pinned collector, approved endpoint, positive fixed tip/count and the
command-specific targets instead of `--bundle`. It performs one proof-only
collection and observes its actual completion before querying/consuming. Failed
collection cannot start the verifier; it never advances or renews local state.
See the complete [collect-and-observe invocation](block-observer.md#collect-and-observe-from-one-explicit-rpc).
For an existing local bundle, the [consumer resource observation guide](consumer-resource-observation.md)
adds a finite metadata series and a separate post-exit empty-root diagnostic.
Inputs, staging and records stay separate; actual process statuses, partial
sampling, caller-protected directory/ACLs and immutable trust settings remain
explicit. Its linked resource reports do not supply consumer-selected budgets
or qualify an advancing-state network pilot.
An explicitly operator-trusted single-RPC experiment can proceed without a
second operator. It does not replace independently authenticated network inputs,
corroboration for a qualified network pilot or the release review gates above.

## Native Windows invocation and evidence boundary

The same arguments work directly in PowerShell. Use arrays for common flags
and inspect `$LASTEXITCODE` immediately; `$?` or a successfully written JSON
file is not enough. A bounded invocation after loading the saved pin is:

```powershell
$pin = (Get-Content -Raw "$records/context-pin.txt").Trim()
$privateRun = New-Item -ItemType Directory -Path (Join-Path $private ([guid]::NewGuid().ToString()))
$common = @('--genesis-config', "$private/anchor.json",
  '--protocol-profile', "$private/activation.json", '--schedule', "$private/producers.json",
  '--window', 'low', '--retain-headers', '256', '--expect-context', $pin, '--state', "$private/state.json")
& $spv watch @common --json --once --peers $peers --quorum $quorum `
  --safety-margin 6 --batch-size 60 > "$records/watch-next.jsonl" 2> "$privateRun/watch-next.stderr"
$status = $LASTEXITCODE
$status | Set-Content "$records/watch-next.exit"
if ($status -ne 0) { throw 'Watch did not complete successfully; inspect the recorded result.' }
```

Raw trust files, state, bundles, collection diagnostics, and endpoint/peer
inventories belong in private storage. Version/configuration/verification
reports omit paths, credentials, endpoints, and private source labels, but
contain chain/anchor identities and, for proof results, account targets.
Review that experiment metadata before sharing any record. These are local
observations, not signed attestations; preserve original exit codes and
partial/failure outputs rather than presenting only successful rows.

Matching pins establish settings consistency only. The implementation still
relies on external anchor/state provenance, operator-attested activation and
producer schedules, and the selected peer assumptions. It does not establish
canonicality, consensus finality, authenticated election transitions, VM
execution, Dynamic Plasma price-transition correctness, or state values.
See the [verification contract](verification-contract.md) for open network
provenance and deployment gates.
