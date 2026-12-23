# Bounded block observer

`tools/observe-block` is a selected reference application for the native-client
pilot. It performs one account-block inclusion check by running the
reviewed verifier and [query-report consumer](query-report-consumer.md), then
prints a fixed summary with actual child completion and elapsed-time records.
It supports complete commitment or segment batches of 1..256 targets. It does
not choose trust inputs or run a background monitor. Its default modes do not
write state: local file mode makes no RPC requests, and explicit single-RPC mode
first runs a pinned collector for one bounded proof-only collection. An optional
[`--advance-state-once` mode](#advance-once-before-observing) first attempts one
bounded watch tick against the same explicit RPC and saved context.

This completes a local application connection, not a public-network pilot or
independent review. `matched` means the entire diagnostic matched the selected
expectations under their explicit trust allowances. It does not prove network
freshness, canonicality, consensus finality, balances or state values. The
summary is unsigned local diagnostic output, not an authenticated receipt.

## Select inputs before checking

Build all three commands from a reviewed candidate. Independently verify source,
toolchain and executable provenance, and retain the selected binary SHA-256
values privately. Hashing an unreviewed downloaded binary is not authentication.
Protect the executables, saved state, trust inputs and input directory against
replacement by other users. The observer's regular-file checks and byte pins
do not close filesystem replacement races or validate directory ownership/ACLs.

Use the [operator workflow](operator-pilot.md) to prepare the anchor-bound
activation profile, producer schedule, explicit K/W selection, saved context
pin, retained state and proof-only bundle. Prepare the consumer expectations
before reading a candidate report, using independently selected account-block
identities and the intended tip/context. Never copy candidate fields to make
a mismatch pass. Profile/schedule sources and saved history remain trusted;
neither the observer nor the consumer authenticates them.

The following Bash example requires those private inputs and reviewed binary
pins. All paths are explicit; no executable is resolved from `PATH`. On Linux and
macOS a path through `link/..` selects what the operating system selects: the
parent of the directory that the link names.
Use `.exe` names on Windows. The programs emit UTF-8 bytes; preserve them through
the calling process API rather than recoding JSON through a shell text pipeline.

```bash
"$OBSERVE" \
  --verifier "$SPV" --verifier-sha256 "$SPV_SHA256" \
  --consumer "$CONSUME" --consumer-sha256 "$CONSUME_SHA256" \
  --command verify-segment \
  --genesis-config "$PRIVATE/anchor.json" \
  --protocol-profile "$PRIVATE/activation.json" \
  --schedule "$PRIVATE/producers.json" --state "$PRIVATE/state.json" \
  --bundle "$PRIVATE_RUN/candidate.json" \
  --expectations "$PRIVATE/expectations.json" --private-dir "$PRIVATE_RUN" \
  --expect-context "$PIN" --window low --retain-headers 256 \
  --timeout 30s > "$RECORDS/observation.json"
```

Every selection shown is mandatory except `--timeout`; duplicate options,
extra positional arguments and unknown options are refused. The error names the
option that is missing or wrong, but never its value. The command is
limited to `verify-commitment` or `verify-segment`. K must exceed the selected
depth W and be at most 4096. Missing profiles/schedules cannot silently select
legacy fallback behavior. A changed retention policy still requires the saved
context pin and full state compatibility checks.

### Try it with the trial inputs

After the consumer page's [trial](query-report-consumer.md#try-it-on-the-trial-report),
set the remaining variables in the same shell:

```bash
OBSERVE="$PRIVATE_RUN/observe-block$EXE"
go build -trimpath -o "$OBSERVE" ./tools/observe-block
sha256() { { sha256sum "$1" 2> /dev/null || shasum -a 256 "$1"; } | cut -d ' ' -f 1; }
SPV_SHA256=$(sha256 "$SPV") CONSUME_SHA256=$(sha256 "$CONSUME")
FETCH_SHA256=$(sha256 "$FETCH") RPC=${PEERS%%,*}
```

Then run the example above, or the one that
[collects from one RPC](#collect-and-observe-from-one-explicit-rpc), as it is. Each
writes `"status":"matched"` to `observation.json`:

```bash
jq . "$RECORDS/observation.json"
```

Another result ends this shell. The file then has the
[category](#summary-and-remaining-pilot-work) that says why. Hashing your own build
here replaces the review of the programs only for this trial.

## Process and file boundary

In local file mode, the observer checks both supplied executable hashes before
starting either child, with a 128 MiB input cap per binary. It snapshots at most 256 KiB of the
selected regular expectations file into a fresh private run directory, then
runs the verifier with `--json --retained-only --expect-context` and every
explicit trust/state setting. It captures up to 4 MiB of verifier stdout.
A successful diagnostic from a failed process is never passed off as a match.
After actual verifier success, the complete report and expectations snapshot
are passed to the existing consumer with that actual zero exit status.

Before each binary hash or expectations read, the observer checks the selected
path's regular-file type and size again, then validates the opened descriptor
before reading. On Linux/macOS, nonblocking open keeps a replacement FIFO from
waiting for a writer; final-component no-follow refuses a replacement symlink.
Both paths use the same descriptor boundary, including the optional collector
binary. Native controls replace inputs exactly between the pathname check and
open, with an owned subprocess deadline and descriptor-close checks. Windows
runs the common type, size, open-error and descriptor controls; those Unix
replacement controls are explicitly skipped there.

The checked descriptor size is only an allocation hint for the expectations
snapshot. The reader still consumes complete bytes through EOF or one byte
beyond the 256 KiB cap, preserves read failures, and handles an ordinary file
growing or shrinking after the size check. The hint is not an expected length
or a content, stability or trust assertion. Binary hashing uses the existing
streamed reader.

`TestObserverExpectationsReadContract` compares raw bytes, errors and consumed
input with the ordinary `io.ReadAll(io.LimitReader(...))` reader selected from
fork main `367281d`. It covers stale/extreme hints, short reads, errors with
final bytes, the exact byte cap, and opened-descriptor replacement sizes. The
same comparison also has a bounded-input fuzz target.
`BenchmarkObserverExpectationsRead` retains both readers and measures only
in-memory buffer allocation for empty, 699-byte, 55,897-byte and 256 KiB inputs.
The repeated bytes are deliberately not valid expectations or evidence. CI
records all three 100-operation repetitions on each native platform; these
observations exclude filesystem I/O, parsing, process memory and network work.

These checks do not authenticate input bytes, exclude ordinary-file replacement
or parent-directory aliases, or prevent replacing a binary after hashing and
before process execution. A regular replacement binary still must match its
selected digest; regular expectations bytes remain a trusted caller input.
Protected directories and a caller-imposed whole-operation deadline remain
necessary, including for stalled ordinary-file I/O.

Consumer stdout is capped at 1024 bytes and must exactly match its fixed JSON
summary encoding, including a terminating newline. Successful consumption
requires actual consumer exit zero, schema 1, `matched`, null category and a
positive target count. Valid exit-2 refusals preserve a fixed known category;
unknown, duplicate, missing, case-aliased or partial output cannot match.
The underlying consumer retains all target, guarantee, context/tip, lossless
integer and trust checks. The observer does not implement them again.

The verifier's report is streamed through the existing 4 MiB stdout cap into
an exclusively created private file, without retaining the complete report in
the observer's memory. Both stream copies must finish and the file must close
successfully before the consumer starts. Create, write, short-write or close
failure refuses the observation; partial report files are never consumed and
remain subject to the same private cleanup. The consumer still checks complete
report bytes, actual verifier exit and the independently selected expectations.
This changes buffering only; it does not authenticate the report channel or
make filesystem I/O subject to a separate deadline.

`TestObserverQueryStagingContract` compares completed bytes with the previous
buffered process reader and exercises the exact cap, oversize/failed children,
exclusive creation, write/short-write/close failure, actual child termination,
and file closure before returning. `BenchmarkObserverQueryStaging` compares
buffered-then-file and streamed-file capture at 0, 699, 55,897 and 4,194,304 bytes.
Its repeated raw bytes are not valid reports or evidence. Three single-operation
repetitions run on each native CI platform. They measure parent Go allocations
and local capture/write time only, with uncontrolled filesystem cache state;
they exclude child execution, report parsing, consumer calls, whole-process
memory, durable storage and network performance. Production budgets still
require independently selected application workloads and hardware.

Applications can pass the completed outer diagnostic to the separate
[observer-report consumer](observer-report-consumer.md), with the actual observer
exit, independently expected target count and explicit local-file/collected/advancing mode.
It checks complete bounded stdin and child completion metadata. The outer report
contains no target identities or context; the caller still binds the protected
report channel to this invocation and retains the underlying expectations.

Each child's stderr is discarded, counted, and capped at 16 KiB. Exceeding
either stream cap cancels that child. Each child has its own positive deadline
(default 30 seconds, at most one minute) and one-second pipe wait limit. An
interrupt cancels the active direct child, waits for completion and attempts
cleanup. This is not a whole-operation deadline or process-tree sandbox;
preflight filesystem reads/hashes have no separate I/O deadline.

The [consumer resource observation guide](consumer-resource-observation.md)
records actual observer and sampler exits separately, uses an isolated existing
staging root and checks its visible contents after both processes settle.
Finite metadata samples do not cover every peak or establish physical storage
usage. The [sampler reference](private-staging-observations.md) retains known
disappearing-entry races and unknown allocation metadata without selecting trust
inputs or deleting remnants.

Temporary expectation/report files use mode 0600 in a newly created directory.
The command attempts removal before emitting its result, and a cleanup failure
cannot report a match. Abrupt termination or cleanup failure can leave raw
files, so the parent directory must already be private; Windows protection
depends on its ACLs. Default modes write no state or companion writer lock.
Keep concurrent writers and all legitimate input replacements under the
application's control; a tip/context mismatch must be investigated explicitly.

## Collect and observe from one explicit RPC

To connect collection and consumption in one invocation, replace `--bundle`
with all of `--collector`, `--collector-sha256`, `--rpc`, `--height`, `--count`
and the command-specific target selection. Every existing trust/state/context,
verifier/consumer pin and private-directory option remains mandatory. Select
expectations before collection; a successful response must not define its own
expected target or trust inputs.

The following example uses the previously selected saved-state tip and query
range from the [operator workflow](operator-pilot.md). `FETCH_SHA256` is the
separately reviewed collector pin and `SEGMENTS` is the explicit account-height
selection. No bundle path is supplied:

```bash
"$OBSERVE" \
  --collector "$FETCH" --collector-sha256 "$FETCH_SHA256" \
  --rpc "$RPC" --height "$TIP" --count $((TIP - OLDEST + 1)) \
  --segments "$SEGMENTS" \
  --verifier "$SPV" --verifier-sha256 "$SPV_SHA256" \
  --consumer "$CONSUME" --consumer-sha256 "$CONSUME_SHA256" \
  --command verify-segment \
  --genesis-config "$PRIVATE/anchor.json" \
  --protocol-profile "$PRIVATE/activation.json" \
  --schedule "$PRIVATE/producers.json" --state "$PRIVATE/state.json" \
  --expectations "$PRIVATE/expectations.json" --private-dir "$PRIVATE_RUN" \
  --expect-context "$PIN" --window low --retain-headers 256 \
  --timeout 30s > "$RECORDS/observation.json"
```

`verify-segment` requires only `--segments`; `verify-commitment` requires only
`--commitments` with the collector's comma-separated account addresses. A local
bundle and RPC collection inputs cannot be combined. Height must be positive
and exceed count; count must be 1..K. Write both in plain decimal without a sign
or leading zero. Frontier selection, peer/quorum discovery,
environment endpoint fallback, checkpoint export and automatic retry of a failed
collection are not offered. The explicit endpoint can contain credentials, which stay out of the
summary. It is limited to 4096 bytes; target arguments are limited to 32 KiB.
Native command-line limits can be stricter.

Optionally add `--momentum-heights "$CONFIRMING_HEIGHTS"` to this RPC mode when
the application has selected the confirming locations. The
[collector's explicit-height rules](fetch-bundle.md#explicit-confirming-momentum-heights)
also apply here: 1..1024 strictly increasing canonical decimal heights inside
`(height-count, height]`. Invalid lists fail before any child runs, and the option
cannot accompany a local bundle. Collection requests the unchanged checkpoint
and each selected momentum instead of the full range. The summary schema,
expectations snapshot and verifier/consumer boundaries are unchanged. Omitting
the option retains contiguous collection; missing evidence still fails the
requested retained-state query. The observer does not infer locations from RPC
confirmation metadata or treat collection as proof of finality.

Before contacting the RPC, the observer checks all three child binary hashes
and required local file paths, then snapshots expectations into its private
directory. The pinned collector receives only the selected endpoint, fixed
height/count, command-specific targets, `--proof-only`, stdout output and the
same deadline. Collector stdout is capped at 64 MiB and must be complete JSON;
stderr is discarded and capped at 16 KiB. Actual exit zero and complete stream
delivery are required before privately writing the candidate and starting the
verifier. Collection failure starts neither verifier nor consumer.

The existing retained-only query still validates the full proof and saved
context; the existing consumer still matches the exact independently prepared
tip/targets and required guarantees/trust allowances. Those checks follow
collection and are not replaced by JSON syntax validation. State, anchor,
profile, schedule and caller expectations are never written. This default RPC
mode never writes state or initializes/advances it implicitly. There is no
profile renewal in any mode.

Collection uses summary schema 2: the existing seven fields plus a `collector`
process record with the same actual-exit/time/byte fields as the other children.
Local file mode retains schema 1 and its exact seven-field shape. A successful
collector with non-JSON output refuses with `invalid_bundle`; other child,
setup, cleanup and output categories/exit rules remain the same. Each child has
its own deadline, not one deadline for the whole operation or a process-tree
sandbox. Syntax checks and private filesystem work have no separate deadline.

## Advance once before observing

Applications that need advancing history can explicitly add all three options
to the RPC invocation above:

```bash
  --advance-state-once --watch-safety-margin "$SAFETY_MARGIN" \
  --watch-batch-size "$BATCH_SIZE"
```

This selection requires an existing regular saved-state file, complete RPC
collection inputs and every existing binary/trust/context/expectations option.
It cannot accompany local file mode. Both watch policies must be canonical
unsigned decimal integers: the margin can be zero, and batch size must be
positive and at most the explicit K. Duplicate, disabled or incomplete selections
are refused before any child starts. There is no implicit margin or batch size.

The observer checks all three executable pins and local input paths and snapshots
the preselected expectations before contacting the RPC. It then runs the pinned
verifier's `watch --json --once` with quorum one and the same explicit endpoint,
anchor, profile, schedule, state, context pin and K/W. The existing watcher checks
and saves one bounded prefix, or reports that it is caught up. It holds its
ordinary writer lock while running. A single RPC remains an operator-trusted
source; this mode provides no peer independence or authenticated fork choice.

Watch stdout is discarded and counted up to 4 MiB; stderr is discarded and
counted up to 16 KiB. Actual exit zero, both complete streams, the per-child
deadline and the existing output-close boundary are required before collection
starts. Failure starts neither collector, retained-only query nor consumer.
A success-looking watch message cannot replace the actual process outcome.
The observer does not parse watch output as inclusion, freshness or finality.

After successful watch completion, the existing collection, retained-only query
and strict consumer run unchanged. The consumer still requires every selected
target and the complete independently selected final tip/context. One batch
may save a useful prefix while leaving that query unavailable. Refusal does not
trigger another tick, widen trust allowances, change expected identities, renew
coverage or lower depth. The caller decides whether and when to invoke another
tick using the same independently prepared expectations.

**This mode can write header state even when the final observation refuses.**
The observer never rolls back saved progress after a collection, query, consumer
or cleanup failure. Timeout or interruption can occur after a save. Preserve
the actual outcomes and inspect the saved state/context before continuing; do
not infer unchanged state from a nonzero observer exit. Serialize state writers
and protect all input paths through the whole operation, including the gap
between watch releasing its lock and the retained-only query opening state.
No wallet, signing, transaction or background service is started.

Advancing mode emits schema 3: schema 2's eight fields plus `watch`, with the
same actual-exit/time/byte fields as the other children. Even preflight refusals
retain the selected schema with unstarted child exits null. Use explicit
`--mode advancing` in the independent observer-report consumer. Schemas 1 and 2
retain their exact shapes and cannot be silently treated as schema 3.

`TestCompiledAdvancingBlockObserver` uses original signed node-corpus bytes,
synthetic trust selections and an owned loopback peer. Separate ordinary
processes reload a six-header saved state, advance three single-header prefixes,
refuse early delayed queries, match all five preselected targets at the intended
tip, and recheck caught-up state. Disconnected, malformed, aliased-range,
expired-profile and stale-peer controls preserve the initial saved bytes and
stop consumption. Unit controls cover failed-success text, deadlines, stream
caps, every binary pin before watch and saved progress after a later failure.
A separate `TestCompiledAdvancingObserverPersistence` runs seven compiled
process flows. A held writer stops before RPC. Replacing only the owned state
destination with a directory after the signed range is requested makes the
actual save fail before collection; the companion lock and parent stay intact.
Explicit fault removal restores the original saved bytes, and a new process
extends that old prefix. Later collection failure and a deliberately different
preselected consumer tip preserve successfully saved progress. Separate caught-up
restarts use the already selected expectations. Every flow checks actual child
exits, the complete reloaded header prefix, writer-lock release, unchanged trust
files, private cleanup and the actual separately implemented outer-reader result. The two
expectation variants are prepared before execution; no report selects them.
These are local filesystem/process controls, including a controlled destination
replacement. They do not qualify disk exhaustion, torn writes, in-flight storage
I/O faults, post-rename durability errors or physical power-loss recovery.

The [finite advancing-history observation](advancing-history-observation.md)
adds three fresh-process ticks over one gateway's historical testnet data and
an unchanged-profile expiry refusal. Its earlier setup/auditor failures and
the boundary between real forwarding and controlled local faults are retained.
Independent network/fork qualification, representative hardware/workloads,
independent review and authenticated distribution remain open acceptance gates.

A single-RPC run is suitable for an explicitly operator-trusted engineering
experiment. It does not supply independent operator corroboration, authenticate
activation/election inputs or establish canonicality/finality. Independent
network qualification and reviewed distribution remain separate gates.

[Selected-height resource observations](selected-observer-resources.md) record
fixed signed-capture runs at K=256/4096 and concurrency one/four, including every
actual process outcome, sampled RSS and group elapsed time. Their local limits
and macOS sampling boundary do not establish network or production capacity.

[Five-block resource observations](signed-batch-observer-resources.md) measure
five distinct signed blocks as one complete batch with the same K/concurrency
choices. All predeclared local limits passed, with every raw sample and actual
process outcome preserved. The fixed loopback replies measure replay costs;
live network latency and qualification remain separate.

[Five-block live findings](live-signed-batch-observation.md) record three complete
signed testnet batch matches, exact position/completeness refusals and an offline
missing-commitment refusal before consumption. Identities and byte oracles were
sealed before proof collection, with unchanged trust inputs and state. These
one-gateway observations do not complete network or release qualification.

## Summary and remaining pilot work

Local file mode's schema 1 reports `status`, nullable fixed `category`,
`checked_targets`, total `elapsed_ns`, and separate `verifier`/`consumer` records. Each child record has
nullable actual `exit_code`, elapsed nanoseconds and observed stdout/stderr byte
counts. An `output_incomplete` child also carries the fixed Boolean
`incomplete_output` fields `stdout_eof`, `stderr_eof` and `wait_delay_expired`.
The last field records whether `Run` returned the exact wait-delay error before
the joined EOF check; it distinguishes that outcome from a nil `Run` error
without both EOF certificates. The fields do not establish why a stream failed
to complete. Successful child records retain their exact four-field shape.
A child that did not start has null status and zero stream counts.
No paths, target identities, fingerprints, binary pins or raw errors are echoed.
Count zero is a failed match, never evidence that an account or block is absent.

The [consumer page](query-report-consumer.md) explains the categories of a report that
does not match. The observer adds these:

| `category` | Usual cause |
|---|---|
| `process_failure` | A program that the observer started ended with an error. The summary has its `exit_code`. Run this program by itself to see the message. |
| `binary_mismatch` | A program does not have the SHA-256 that you gave. |
| `invalid_bundle` | The collector did not return a complete JSON bundle. |
| `timeout` | A program did not finish within `--timeout`. |
| `cancelled` | You stopped the observer. |

On Linux and macOS, both Ctrl+C (`SIGINT`) and `SIGTERM` enter the existing
cancellation path. The observer cancels and joins its direct child, closes the
staged report and removes its private run files before returning exit 2 with
category `cancelled`. A consumer's complete `matched` output cannot override
that cancellation. Check the actual outer exit and complete summary as usual.
This cleanup requires the process to run its cancellation path; abrupt process
termination or power loss can still leave private files. Any state saved by an
earlier explicit watch remains saved.

`TestCompiledObserverSignalCancellation` runs the ordinary observer with
controlled verifier and consumer children. Four native Linux/macOS cases
check signal delivery during each phase, actual child completion, OS release
of a child lifetime lock, private staging removal and unchanged input files.
The Windows invocation explicitly skips this native signal-delivery test.
These are process-lifecycle checks; the controlled children do not verify
headers, run the strict consumer or establish network acceptance.

Exit 0 means complete matching, 2 means refusal/process/limit failure, 64 means
invalid invocation, and 70 means local setup, cleanup or output failure.
Each bounded stream copy records a real read EOF without bypassing capped
writes. After `Run` joins both copies, its exact `exec.ErrWaitDelay` can be
settled as complete only when both streams reached EOF without a copy error.
Missing EOF remains `output_incomplete` with exit 2 even when the child exited
0; partially copied query output never reaches the consumer. Cancellation,
stream limits, write errors and nonzero child exit still refuse the workflow.
Other process errors retain `process_failure`, including errors that merely
wrap the timer error. The one-second pipe wait, caps, child deadlines and
successful report fields are unchanged. This does not establish the EOF state
or cause of historical failures. In particular, the first Windows general CI
attempt for PR #278 retained an `output_incomplete` refusal after child exit 0;
that older record lacks per-stream EOF facts. The additional failure metadata
does not repair or qualify that attempt. Check
the observer's actual process status too: a broken output channel can leave
partial JSON. Elapsed samples include startup and observed process completion;
total time also includes preflight, private file preparation and cleanup before
encoding output. Byte counts include an observed write that exceeds a stream
cap, not unread bytes after cancellation. These records are observations, not
RSS, cold-I/O, percentile, throughput or real hardware budget guarantees.

`TestCompiledBlockObserver` runs the three ordinary compiled commands against
pinned node-derived v1 segments and v2 flat content, with explicit K=16 and
synthetic anchor/profile/schedule inputs. It covers repeated read-only success,
binary/context/retention drift, wrong targets/tips, unsupported guarantees and
refused header extension. Native child-process tests cover actual nonzero exit,
stream bounds, cancellation, failed start and inherited-pipe delivery failure
despite exit zero. The offline pilot records both.

`TestConcurrentObservationProcessCancellation` starts four real direct children
behind explicit readiness/release gates. It cancels one active child after that
child has emitted a complete matched summary, then exceeds another child's
stdout or stderr cap while two independent siblings remain live. Both siblings
must subsequently complete with their exact unmodified streams and exit zero.
OS-held locks establish actual helper lifetime and release after each runner
returns; all owned runners settle before fixture cleanup. This native offline
case checks per-invocation cancellation, stream isolation and refusal of a
successful diagnostic from a cancelled process. Its settlement guards are test
controls, not latency budgets, process-tree supervision or network evidence.

`TestCompiledRPCBlockObserver` adds ordinary collector/verifier/consumer/observer
execution against node-derived v1 evidence through one loopback RPC. It covers
both target commands, all child pins, collection failure/deadline/failed start,
context and target mismatch, explicit endpoint precedence, recovery, private
cleanup and unchanged inputs/state. It is synthetic conformance, not a live
testnet or independent-operator result.

`TestCompiledRPCObserverDelayedInclusion` exercises the joined command using
the existing mixed v1/v2 node corpus, with separate confirming momentums and
preselected signed and embedded segments. It requires signature authenticity
for the signed segment and refuses that requirement for the embedded segment.
Depth and retained-history refusals stop before consumption; fetched evicted
evidence cannot restore state, and a newer collection cannot advance the
selected tip. A changed v2 price fails collection before verification. Every
case preserves the fixed trust inputs, contexts, expectations and states,
checks actual child exits and removes private files. These remain local
synthetic-attestation checks; they do not establish network activation or
finality.

`TestCompiledRPCObserverSelectedMomenta` repeats those eight boundaries with
explicit confirming-height selection, refuses an omitted required confirmation,
and compares exact proof bytes against contiguous collection for both target
modes with one and two peers. Transport tests separately check sorted selection,
exact returned heights, shared response/evidence limits and whole-peer quorum.

The next acceptance gate is this selected application's controlled network run:
independently authenticated chain/anchor/profile/schedule and approved peers,
real selected block identities, target hardware and memory/latency/concurrency
budgets. Record restart, disconnection, stale peer, expiry and delayed-query
observations separately from synthetic CI. Independent review of the exact
candidate and source/binary/report-channel provenance remain release gates.
