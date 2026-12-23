# Reference query-report consumer

`tools/consume-query-report` matches a complete local query diagnostic against
independently selected expectations. It supports `verify-commitment` and
`verify-segment` in retained-only mode. It reads two regular files and writes
one fixed JSON summary; it makes no RPC requests, invokes no subprocess, and
does not load or write verifier state.

The [block observer](block-observer.md) supplies a selected reference application
that runs this consumer and the verifier with actual process-status capture,
bounded streams/deadlines, explicit binary pins and private temporary files.

This is a reference for a read-only integration, not a signed receipt, public
SDK, or real consumer pilot. The caller must trust the local verifier executable,
capture its actual process status, and preserve the integrity of the report and
expectations files. An attacker who can replace these inputs can fabricate a
matching diagnostic. Neither the context digest nor this tool authenticates
the report, anchor, saved history, activation, schedule, peer selection, or
network freshness. The selected observer's network pilot and independently
authenticated trust inputs remain external gates.

## Independent expectations

Prepare a private schema-1 expectations file before consuming the candidate
report. Select the command, approved context fingerprint, intended verification
tip, and the entire target batch independently. Use the previously approved
configuration pin and explicitly selected target identities; do not copy these
values from the candidate report or regenerate a pin to make a mismatch pass.

This template illustrates the fields. Replace every placeholder and illustrative
height with independently justified values; it is not an executable trust preset.

```json
{
  "schema_version": 1,
  "command": "verify-segment",
  "context_fingerprint": "<approved lowercase 64-hex fingerprint>",
  "verification_tip": {
    "hash": "<independently selected lowercase 64-hex tip hash>",
    "height": 10000
  },
  "targets": [{
    "scope": "segment",
    "index": 0,
    "block_index": 0,
    "account_header": {
      "address": "<selected lowercase 40-hex raw address>",
      "height": 42,
      "hash": "<selected lowercase 64-hex account-block hash>"
    }
  }],
  "required_guarantees": ["CONTENT_INCLUSION"],
  "allowed_trust_assumptions": [
    "TRUST_CONFIGURED_ANCHOR",
    "TRUST_PERSISTED_STATE",
    "TRUST_EXTERNAL_PROTOCOL_PROFILE",
    "TRUST_EXTERNAL_PRODUCER_SCHEDULE",
    "TRUST_RETAINED_WINDOW_DEPTH"
  ]
}
```

With `--known-producers` also allow `TRUST_KNOWN_PRODUCERS`. The approved fingerprint then
shows that the report used the reviewed list. A report with context schema 3 has to name
this label in `state_trust` and in every row, and another report must not.

For commitments, use `command: "verify-commitment"`, `scope: "commitment"`,
the zero-based commitment `index`, and `momentum_height`; omit `block_index`.
For segments, include the zero-based segment `index` and `block_index`; omit
`momentum_height`. Account identity always includes address, height and hash.
The address is the raw form of the `z1` address. [This block](#try-it-on-the-trial-report)
converts one with `jq`.
Index zero is required explicitly. Heights and other unsigned integers are
decoded as `uint64`, including values above JavaScript's exact number range.

Expectations must contain 1..256 targets with unique input positions. Every
report row must match one entire expected reference, with no missing or extra
rows. Row order may differ. Each row must be `ACCEPT` with `ReasonOK`, and its
`failed_at` must be `-1` for commitments or the block index for segments, as
specified by the existing verifier report. The latter is an underlying result
index, not a failure indication on accepted segment rows.

The required guarantee set must include `CONTENT_INCLUSION`. It may also
request `HEADER_CHAIN_INTEGRITY`, `SIGNATURE_AUTHENTICITY`, or
`PRODUCER_AUTHORIZATION`, but every requested guarantee must be present in
each matching row's own `proven` array. Current inclusion rows do not establish
all those extra guarantees: requesting one they lack refuses the match. The
consumer never combines header or unrelated row guarantees, or promotes a
`not_proven` value. It refuses requests for `CANONICALITY`, `STATE_TRANSITION`
and `STATE_VALUE_INCLUSION`.

All reported state and per-row trust assumptions must be known and explicitly
allowed. Retained queries must report configured-anchor and persisted-state
trust at both levels. Omit assumptions the consumer is unwilling to accept;
the illustrative allowance list above is not a security recommendation. The
complete vocabulary is in [the verification contract](verification-contract.md).

## Capture completion, then consume

Build the reference tool and the verifier from the reviewed source candidate.
Capture the verifier's exit status immediately, including nonzero status or a
signal exit. Do not use the report's internal `exit_code` as the process status.
The status flag is mandatory even for zero. Any nonzero signed 64-bit status,
including Windows exception codes or a process API's negative signal status,
refuses the match before reading the files.
Each of the three options must occur exactly once. Repeated report paths,
expectations paths or process statuses are invalid invocation, even when their
values agree or their single/double-dash and equals/separated spellings differ.
No later option can replace a supplied failure status or input selection.
A Bash example uses `PRIVATE`, `PRIVATE_RUN` and `COMMON` from the operator
workflow. Keep the independently prepared expectations outside the candidate
report's output file:

```sh
go build -trimpath -o "$PRIVATE_RUN/consume-query-report" ./tools/consume-query-report
go build -trimpath -o "$PRIVATE_RUN/zenon-spv" ./cmd/zenon-spv

verifier_status=0
"$PRIVATE_RUN/zenon-spv" verify-segment "${COMMON[@]}" --json --retained-only \
  "$PRIVATE_RUN/candidate.json" > "$PRIVATE_RUN/query.json" 2> "$PRIVATE_RUN/query.stderr" \
  || verifier_status=$?
printf '%s\n' "$verifier_status" > "$PRIVATE_RUN/query.exit"
"$PRIVATE_RUN/consume-query-report" --report "$PRIVATE_RUN/query.json" \
  --expectations "$PRIVATE/expectations.json" --verifier-exit-code "$verifier_status"
```

`COMMON` must include the independently approved trust files, saved state and
`--expect-context` pin, as in [the operator workflow](operator-pilot.md).
If using its `record` helper, pass the recorded query exit status without
replacing a nonzero value. On Windows, capture `$LASTEXITCODE` immediately and
preserve native UTF-8 report bytes using the caller's process API. Do not feed
UTF-16 or BOM-prefixed shell output to this strict JSON consumer.

Successful output and process exit zero are:

```json
{"schema_version":1,"status":"matched","category":null,"checked_targets":1}
```

Process failure, invalid input or any mismatch produces `status: "not_matched"`,
a fixed category, and `checked_targets: 0`; no partial match is reported. Exit
2 means no match, 64 means invalid invocation, and 70 means an input/output
operation failed. Check the consumer's actual exit status too: an output error
can leave a partial summary. The summary omits references, chain identities,
fingerprints, file paths, raw errors and private report caveats. The input
files still contain sensitive query and trust information and remain private.

| `category` | Usual cause |
|---|---|
| `process_failure` | The verifier did not exit with 0. Its own report or stderr says why. |
| `input_unavailable` | A path is wrong, or the file is unreadable or too large. |
| `invalid_expectations` | The expectations have a wrong format, for example a `z1` address instead of hex. |
| `invalid_report` | The report is not a complete JSON report of a supported version. |
| `report_mismatch` | The command, tip, context pin or outcome differs. |
| `target_mismatch` | The report covers another block: its address, height, hash or position differs. |
| `guarantee_mismatch` | A required guarantee is not in `proven`. |
| `trust_mismatch` | The result relies on an assumption that you did not allow. |

### Try it on the trial report

After the operator guide's [trial](operator-pilot.md#trial-inputs-from-public-nodes),
these blocks check its `segments.json` in the same shell. They take the tip from
`state.json` and the block hash from a node. That node also supplied the evidence,
so a match shows only that the programs work together.

First convert the address. The 32 characters after `z1` are its raw bytes in base 32,
and the expectations need them in hex:

```bash
ADDRESS=${SEGMENTS%:*} HEIGHT=${SEGMENTS#*:}
RAW=$(jq -rn --arg z1 "$ADDRESS" '
  [$z1[2:34] | split("")[] as $c | "qpzry9x8gf2tvdw0s3jn54khce6mua7l" | index($c)]
  | [range(0; 32; 8) as $i | reduce .[$i:$i + 8][] as $v (0; . * 32 + $v)
     | . as $n | range(9; -1; -1) as $d | ($n / pow(16; $d) | floor) % 16]
  | map("0123456789abcdef"[.:. + 1]) | add')
HASH=$(rpc getAccountBlocksByHeight "\"$ADDRESS\",$HEIGHT,1" | jq -er '.result.list[0].hash')
echo "block $HEIGHT of $RAW has the hash $HASH"
```

Then write down what the report must show:

```bash
jq --arg pin "$PIN" --arg raw "$RAW" --argjson height "$HEIGHT" --arg hash "$HASH" '{
  schema_version: 1, command: "verify-segment", context_fingerprint: $pin,
  verification_tip: (.retained_window.tip | {hash, height}),
  targets: [{scope: "segment", index: 0, block_index: 0,
    account_header: {address: $raw, height: $height, hash: $hash}}],
  required_guarantees: ["CONTENT_INCLUSION"],
  allowed_trust_assumptions: ["TRUST_CONFIGURED_ANCHOR", "TRUST_PERSISTED_STATE",
    "TRUST_EXTERNAL_PROTOCOL_PROFILE", "TRUST_EXTERNAL_PRODUCER_SCHEDULE",
    "TRUST_RETAINED_WINDOW_DEPTH"]
}' "$RECORDS/state.json" > "$PRIVATE/expectations.json"
```

Build the consumer and run it:

```bash
CONSUME="$PRIVATE_RUN/consume-query-report$EXE"
go build -trimpath -o "$CONSUME" ./tools/consume-query-report
"$CONSUME" --report "$RECORDS/segments.json" --expectations "$PRIVATE/expectations.json" \
  --verifier-exit-code "$(cat "$RECORDS/segments.json.exit")"
```

It prints the `matched` line shown above. To see a mismatch, first run `set +e`,
because its exit code 2 would end this shell. Then change the hash, a height or the
tip in `expectations.json` and repeat the last command. It prints `not_matched` with
the category. Restore the file and run `set -e` before you go on. The conversion does
not check the address checksum. `fetch-bundle` checked it when it collected the block.

The [block observer](block-observer.md#try-it-with-the-trial-inputs) can use the same
expectations.

## Parsing and evidence limits

Matching requires report schema 1, the expected command, `retained_only`, actual
verifier exit zero, internal exit zero, `error: null`, `persistence: "read_only"`,
and a supported context schema 1, 2 or 3. The consumer independently recomputes
the context digest using the published binary encoding and compares it with
the expected pin. It also requires the exact expected tip hash and height;
that comparison is not a canonicality or freshness test.

The parser refuses unknown, case-aliased, missing and duplicate keys, null
required values/arrays, conflicting guarantee sets, unknown trust names,
noncanonical hex, floating/exponent numbers, integer overflow and extra JSON
values. Nullable fields follow the documented report schema. It bounds input
to 4 MiB per report and 256 KiB per expectations file, nesting to 16 levels,
values to 16,384, each array/object to 256 entries, strings to 4,096 bytes and
object keys to 128 bytes. Input type and size are checked before opening, then
the opened descriptor is checked again before reading. Inputs must be regular
files, not directories or symlinks. On Linux/macOS, a nonblocking open prevents
a replacement FIFO from waiting for a writer, and final-component no-follow
keeps a replacement symlink from being opened. Native subprocess controls
exercise both replacements with an owned deadline; other platforms explicitly
skip those controls while running the common descriptor checks.

These checks do not authenticate reports, close every pathname race, establish
directory ownership, or bound ordinary-file reads on a stalled filesystem.
Protected, stable private directories and a caller-imposed process deadline
remain necessary. The byte limits are not a total process heap or RSS guarantee.

A segment row identifies an accepted block by address, height and hash. The
report carries neither the block's fields, such as recipient and amount, nor
its committing momentum. On `main` after `v0.1.0-rc2`, a Go application can
read the verified fields from `Result.Block` in the
[public API](public-go-api.md). Reading them from the proof bundle with another
parser is not equivalent. The bundle decoder follows Go's `encoding/json`, so a
parser with different rules for repeated or differently cased keys can read
values that the verifier did not hash.

The [consumer resource workload](query-consumer-resources.md) records whole
compiled-process elapsed time and native peak memory for 1, 16 and 256 matched
targets. It excludes preparation and verifier execution, uses recently written
files, and makes no latency, concurrency or maximum-RSS guarantee.

The [context hash observations](consumer-context-hash-allocations.md) record
bounded digest-function allocations for both context schemas and 0/16/256
checkpoints. Streaming preserves the independently selected complete encoding
and fingerprints. These function observations exclude parsing, file reads,
validation and process memory.

Unit tests cover full-width integers, ambiguous JSON, published context
fingerprints and fixed private output. A compiled node-corpus workflow covers
commitments and flattened segments, explicit retention, reordered rows,
actual process failure, and target/guarantee/trust mismatches. Mutated diagnostics
test consumption only. Native offline CI establishes bounded synthetic
compatibility; it does not complete a network pilot, authenticate trust inputs,
prove finality or state values, or perform a network pilot.

The [independent Python decision checks](independent-consumer-checks.md) compare
a compiled consumer with separately implemented parsing, context hashing and
matching on a fixed synthetic corpus with preselected expected decisions.
