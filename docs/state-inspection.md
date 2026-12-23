# Read-only trusted-state inspection

Inspect a saved state without a bundle or RPC refresh:

```sh
./zenon-spv inspect-state --state state.json --json
./zenon-spv inspect-state --state state.json --genesis-config anchor.json \
  --protocol-profile activation.json --schedule producers.json --window medium --json
```

The command uses the same explicit/default anchor selection, strict window
tiers, activation-profile matching, bounded state loader, and retained producer
authorization as verification. Supply the same trusted anchor and profile used
to create the file. A producer schedule is required only when selected with
`--schedule`; the file does not remember or mandate that optional policy.

Inspection rechecks retained header layout, hashes, signatures, linkage,
increasing times, and applicable checkpoints before describing the effective
window. It cannot authenticate the file's origin or reconstruct evicted
ancestry. Protect the local state and configuration as trust inputs.

## Read-only behavior

Inspection never initializes, saves, or replaces state; it creates no writer
companion or temporary output file and makes no RPC requests. It can run while
a cooperating writer holds the [state lock](state-writer-locks.md). It reads the
snapshot visible when the file is opened, so a concurrent replacement may make
the displayed tip stale immediately. It provides no transaction spanning later
commands, and filesystem access-time behavior is outside this guarantee.

The requested policy controls the in-memory window. A smaller policy can trim
the loaded view without changing the saved file. A larger policy increases its
capacity but cannot recover previously evicted headers. The report describes
this effective view, not the original file's capacity or complete history.

With explicit `--retain-headers K`, depth W and capacity K are independent.
Schema 3 files require that option on resume; omission is an operational error.
The full saved window is reauthorized before any resize. The nested context
is schema 2, or schema 3 with known producers, and identifies K. See
[retention policy](retention-policy.md).

## JSON schema 1

`--json` emits one object on stdout with no progress text. Omit it, or pass
`--json=false`, for a short text report. Text failures use stderr and name the usual
causes. Invalid arguments and paths are not echoed. `--help` prints usage and exits 0 without loading
configuration. As with other commands, put flags before any positional input;
inspection accepts no positional input at all.

| Field | Meaning |
| --- | --- |
| `schema_version`, `command` | `1` and `inspect-state`. |
| `status`, `exit_code` | `inspected`/0, `rejected`/1, `refused`/2, or `error`/64 or 70. |
| `reason` | A verifier reason for missing evidence or a retained producer authorization failure; otherwise `null`. |
| `error` | Fixed `stage` and `category` for usage/setup failures; otherwise `null`. Raw error text and input paths are excluded. |
| `persistence` | Always `read_only`. |
| `verification_context` | Captured [settings and fingerprint](verification-context.md) after successful loading and authorization; otherwise `null`. |
| `retained_window` | Effective `count`, `capacity`, `oldest`/`tip` hash-height references with their times `oldest_timestamp_unix` and `tip_timestamp_unix`, and optional `depth_eligible` range; otherwise `null`. |
| `momentum` | Only with `--height`: `hash`, `height` and `timestamp_unix` of this momentum. |
| `known_producers` | Only with `--known-producers`: the `schedule_hash` of the list, how many producers are `listed`, `active` and `required`, and `through_height`, the last momentum with this support, or `null`. Active producers signed a retained momentum. |
| `state_trust` | External trust inputs for the inspected state; empty on failure. |
| `caveats` | Explicit limitations; these are not proof guarantees. |

The `depth_eligible` range contains retained heights with at least `W` headers
strictly after them, including both `from_height` and `through_height`. A
`null` range means no retained height satisfies that condition. It does not
indicate missing content evidence, balance proofs, or consensus finality.
For example, heights 4003 through 4009 with `W=6` have one depth-eligible
height, 4003. Inspecting that same file with `W=60` still succeeds, but reports
no depth-eligible height. A proof query must independently satisfy every other
verification requirement.

A time is the one that the producer of the momentum signed, in seconds since 1970. The
text report shows it in UTC. The report gives no error if `watch` has stopped or if its
nodes stand still, so compare the time of the tip with the clock. With a running `watch`
the tip is usually one to three minutes old.

`--height <momentum>` adds one retained momentum to the report, for example to learn the
time of a payment. If the state does not hold this height, the result is `refused` with
`ReasonHeightOutOfWindow` and exit 2, and the text report names the heights that it holds.
`v0.1.0-rc2` has neither the times nor this option.

`--known-producers <path>` reads the producers from a schedule file, and
`--min-known-producers <N>` sets how many different ones must support a momentum. It is
10 by default. With the same options, `verify-segment` and `verify-commitment` refuse every
block above `through_height`, because the nodes can have made up those momentums. A block
also has to be in the `depth_eligible` range. The state must keep many more headers than
this number, so select `--retain-headers` too. A list or a number that cannot be used ends in exit 70 at
`known_producers`, and an incomplete selection in exit 64. See [known
producers](producer-set-verification.md#11-known-producers).

Missing and initialized-but-empty files return `refused` with
`ReasonMissingEvidence`; they are never created or populated. A producer
mismatch is `rejected`, and uncovered producer heights are `refused`. Invalid
files, anchor/profile mismatches, and unreadable configuration return an
operational error. Usage errors exit 64. Failures expose no authorized window.

Both stdout framing and the exit status matter: an output write failure exits
70 even if an earlier serialized report said inspection succeeded. A closed
pipe can instead terminate the process according to the operating system.
Parsing errors use JSON only if `--json` was parsed successfully before the
failure. Heights use unsigned 64-bit integers; consumers must decode them
without floating-point precision loss.

## Evidence and privacy limits

`inspected` is a diagnostic status, not proof ACCEPT. There are no `outcome`
or `proven` fields. The report establishes no network freshness, elected
producer set, canonicality, consensus finality, or state-value inclusion.
Paths, RPC endpoints, profile source labels, and schedule audit metadata are
omitted. Anchor, header, schedule, and settings identities remain visible by
design. Record [build identity](build-identity.md) separately when needed.

`VerifiedState.RetainedSummary()` exposes the same constant-size window view, and
`RetainedMomentum(height)` one momentum of it,
without copying signatures or headers. Its values are detached; changing them
cannot mutate the state handle. Zero handles return `ErrUninitializedState`;
initialized empty handles have zero count and null bounds/range.

Tests compare depth ranges with real proof queries, including maximum uint64
heights, zero depth, eviction, and a stronger resume policy. Command and
compiled-process tests exercise node-derived bounds, invalid state, producer
authorization, output failures, active-writer coexistence, zero RPC calls,
and unchanged file bytes, identity, modification time, and mode.
