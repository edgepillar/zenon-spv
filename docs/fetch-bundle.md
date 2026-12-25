# Fetching a candidate bundle

`fetch-bundle` assembles momentum headers, optional content evidence, and
account segments for later verification. It recomputes hashes and binds RPC
responses to their requested ranges. It does not independently authenticate
the generated checkpoint, validate the full chain, or establish finality.

## Peer selection

- An explicit, nonempty `--peers` list selects those endpoints, even when it
  contains one entry and `--rpc` or `ZENON_SPV_RPC` is also configured.
- An explicit `--rpc` without an explicit `--peers` overrides an environment
  peer list. An explicitly empty RPC selection fails instead of using that list.
- Without transport flags, `ZENON_SPV_PEERS` takes precedence over
  `ZENON_SPV_RPC`. `--peers ""` clears the environment peer list and permits
  the RPC fallback.
- The same resolved selection is used for momentum and account-block queries.
  Quorum zero means unanimity; positive quorum must not exceed the selected
  endpoint count. A single peer therefore permits only quorum zero or one.
- Repeated configured URLs and empty entries fail before RPC or output writes. So
  `--peers "$NODE1,$NODE2"` with an unset `NODE2` is an error, and `NODE1` does not
  decide alone. The list and quorum are not silently reduced, and diagnostics name
  only list positions.
  Comparison removes surrounding whitespace and folds spellings that net/http
  requests identically: scheme and host case, port number spelling, a default
  port, an empty path and a fragment. IP addresses take their canonical form,
  so uncompressed IPv6 and IPv4-mapped IPv6 match the plain address, and a
  single trailing root dot is ignored. Folding errs toward refusing the list.
  Other distinct strings, such as two DNS names for one server, can still
  reach the same peer.

Endpoint counts do not establish independent operators. Multi-peer agreement
does not make a checkpoint obtained from those peers an independent trust root.

To use your own go-zenon node, select it by IP address, for example
`http://127.0.0.1:35997`. The node answers HTTP 403 to a host name that is not in
`HTTPVirtualHosts` in its `RPC` settings, and the error here is then
`rpc http 403`. In v0.0.10 that list is empty by default, so
`http://localhost:35997` fails too. The public nodes in these guides reported
v0.0.10 on 22 December 2026.

On Linux, the released programs since `v0.1.0-rc3` look up host names without the
system's C library. They use `/etc/hosts` and DNS. A name that only another
service knows, such as a `.local` name, needs an entry in `/etc/hosts` or an IP
address in the URL.

RPC calls refuse HTTP redirects, including same-origin and relative redirects.
Select the final endpoint explicitly when a provider moves its RPC service.
A 301, 302, 303, 307, or 308 response is an HTTP failure; no request is sent to
its `Location`. This also prevents 307/308 responses from replaying query bodies
to an unselected service. A refused peer supplies no quorum response and cannot
publish a candidate or checkpoint. DNS resolution, a configured proxy, and
shared operators remain transport and independence assumptions.

`fetch-bundle` and `watch` use the proxy in `HTTPS_PROXY` or `HTTP_PROXY` for a
matching URL scheme and connect directly to hosts in `NO_PROXY` and to
localhost. `v0.1.0-rc2` and earlier ignore these variables and always connect
directly.

Help and usage output omit the values of `ZENON_SPV_RPC` and `ZENON_SPV_PEERS`
while preserving their runtime defaults. This keeps endpoint credentials out
of the generated defaults listing; it does not redact shell history, process
arguments, or unrelated application diagnostics.

Invalid flag syntax uses the fixed stderr diagnostic
`fetch-bundle: invalid command syntax` and exits with code 1 before RPC or
output publication. Supplied flag names and values are not echoed. Every other failure
while collecting a bundle also exits with code 1, for example a peer that does not answer.
This program gives no verdict, so its 1 is not the `REJECT` of `zenon-spv`. Explicit
`--help` or `-h` retains the existing usage text and exit code 1, without
printing selected or environment endpoint credentials.

[RPC diagnostics](rpc-diagnostics.md) identify peers by their configured list
positions and omit endpoint credentials and free-form server error messages.
Status codes and failure categories remain available for troubleshooting.

## Input bounds

Invalid options fail before RPC requests or output-file writes. The command
accepts no positional arguments. `--height` must be `-1` for the frontier or
a positive final bundle height. A pinned height must exceed `--count`, leaving
room for a positive checkpoint height. A resolved frontier is checked for the
same condition before requesting its header range.

`--count` is limited to 1 through 100000 momentums, matching the verifier's
default header cap. The fetched range also includes one preceding checkpoint.
Momentum and account ranges use requests of at most 1024 rows, matching the
[node RPC cap](https://github.com/zenon-network/go-zenon/blob/e58d8e80eabd9fd5630ed62e0707424d96b5303c/rpc/api/utils.go).
For example, 4096 bundle headers plus their checkpoint require five requests
to each selected peer. Each peer must supply a complete usable range before
it can contribute to quorum; pages from different incomplete peers are not
combined.
`--timeout` must be positive and bounds the overall fetch phase. One request may
use all of it, but only 10 seconds to connect and 10 more for the TLS handshake. A
host that is down gives no answer, however long one waits.

With several peers, every request goes to all of them. When it is clear whether
there is a quorum, the command still waits for the other peers, because a late answer
can disagree. This wait lasts 10 seconds, or a quarter of the time that it took to get
there. After a peer was late, only the 1st, 2nd, 4th, 8th and so on of the next
requests waits 1 second for it, until it answers in time. A wait uses at most half of
the time that is left for waiting, and all waits together stay below half of
`--timeout`. So peers beyond the quorum cannot use up the time of the others. In
`v0.1.0-rc2` and earlier a silent peer could do that, and every request ended after 30
seconds, even with a longer `--timeout`.

A large answer that has arrived is still read to its end, which can take a second or two
more. In `v0.1.0-rc3` and earlier, one hostile peer could make every program that asks
peers use several gigabytes of memory, or take ten seconds and more after the time limit.
It needed an answer with a very long address or with millions of members. Newer versions
refuse such answers early.

Segment queries require positive heights. Each segment is limited to 10000
blocks, with at most 1000 segments and 100000 blocks in total, matching the
default verifier limits. Inclusive ranges ending at `uint64` maximum remain
valid when they meet those limits. Zero starts are rejected before range
arithmetic, including a zero-to-maximum range that would otherwise wrap.

Nodes may impose smaller limits. Each complete per-peer range shares a 64 MiB
response-byte budget and a 1,000,000-member nested-evidence budget across pages.
The typed fetch API also caps a complete range at 100001 rows. Any page failure
discards the range and stops its remaining requests.

## Evidence and output bounds

When target selection observes a signed header, the fetched range must end
with the same hash, public key, and signature. This covers single-peer frontier
selection and both explicit-height and frontier selection with multiple peers.
A conflict fails before fetching account segments, encoding candidate evidence,
or publishing files/stdout, including `--proof-only` output. Existing bundle
and checkpoint destinations remain untouched.

An explicit single-peer height queries that range without a frontier lookup
and has no earlier selected header to compare. Matching the
selected envelope is only a consistency check between observed responses. The
candidate still requires the verifier's signature, linkage, and policy checks,
and a fetched checkpoint is not an independent trust root.

Assembly permits at most 10000 commitments, 100000 content members per flat
evidence item, and 1000000 flat members in total. The aggregate counts every
serialized repetition: sharing a content slice in memory does not reduce its
wire or verifier cost. The command checks these limits before copying content
or fetching account segments and returns no partial evidence on refusal.

The emitted bundle uses compact JSON with a final newline, capped at 64 MiB
including that newline. In December 2026, 100000 mainnet headers took 67,100,124 of
these 67,108,864 bytes, so a bundle that also carries proofs needs a smaller
`--count`. Encoding proceeds by individual headers, commitments,
and account blocks so repeated flat evidence cannot create an unbounded
whole-bundle JSON scratch buffer. Headers and commitments are encoded before
account queries begin. Each fetched segment is encoded immediately, then its
decoded objects can be released before the next query. The command does not
retain a decoded list of all requested segments. A byte-limit or source error
stops further segment queries and discards the encoded prefix.

No bundle bytes are written to files or stdout until this bounded encoding
succeeds. This bounds accumulated encoded output, not process memory: header
and commitment objects, the current segment's RPC responses and decoded data
(including per-peer responses for quorum), buffer capacity, and per-item encoder
scratch space require additional memory. The response bytes across every page
of one range share a separate 64 MiB cap. Typed RPC decoding also caps content
and descendant lists at 100,000 members each and 1,000,000 members across that
complete range (or one frontier response); see
[RPC query binding](rpc-query-binding.md). These transport guardrails do not
replace the collector's repeated-evidence or verifier policy checks.

The candidate can still fail signature, linkage, commitment, or policy checks.
Authenticate checkpoint provenance and run the verifier before using evidence.

## Bundle format

A bundle is one JSON object. All commands and the [Go API](public-go-api.md) read the
same format, and a program that queries a node itself can write it too. See the
recorded [headers](../examples/verify-bundle/testdata/headers.json) and the recorded
[proof of one block](../examples/verify-bundle/testdata/payment.json).

| Field | Content |
| --- | --- |
| `version` | `1` |
| `chain_id` | The chain ID of the network, 1 for mainnet. |
| `claimed_genesis` | The hash of the anchor that the bundle was made for. |
| `headers` | Momentums in ascending order without gaps. The list is empty in a proof-only bundle. |
| `commitments` | One entry for each account block: the `height` of the momentum that confirmed it, the `address`, `height` and `hash` of the block as `target`, and the complete content of that momentum as `flat.sorted_headers`. |
| `segments` | One entry for each range of account blocks: the `address`, and the `blocks` in ascending order without gaps. |
| `state_value_proofs` | Reserved for balances. The verifier refuses every entry. |

Momentums and account blocks have the field names of the node's RPC answers, with
these differences:

- Addresses and token standards are their raw bytes in hexadecimal, not `z1…` or
  `zts1…`.
- `amount` is a JSON number with all its digits. It can exceed 2^53, the limit of a
  parser that uses floating-point numbers.
- `dataHash` replaces `data` and is its SHA3-256 hash. `descendantBlocksHash` replaces
  `descendantBlocks` and is the SHA3-256 hash of their hashes in order.
- `contentHash` replaces `content`. It is the SHA3-256 hash of all its entries, each as
  20 bytes of address, 8 bytes of big-endian height and 32 bytes of hash, sorted by
  these bytes.

## Headers for a resumed state

By default a header bundle claims its observed window start as
`claimed_genesis`, and `--checkpoint` can export that start. That suits a
fresh `verify-headers` run that adopts the checkpoint. A Go consumer that
resumes a saved state with the [public API](public-go-api.md) checks every
bundle against its own anchor, so it rejects that claim with
`ReasonGenesisMismatch`. Pass `--genesis-config anchor.json` with the same
independently selected anchor. The bundle then claims that anchor after the
collector checks its chain ID and any fetched momentum at the anchor height.
`--checkpoint` is refused in this mode because the bundle stays bound to the
existing anchor. Since `v0.1.0-rc3`, a window that starts below the anchor
height is refused, because no state from that anchor can accept its first
header. With `--proof-only`, a range whose last fetched height is at or below
the anchor height is refused, because a state from that anchor retains only
later headers, so no commitment in it can match. The first header must link
to the retained tip, so choose `--height` and `--count` such that height minus
count is the tip height:

```sh
fetch-bundle --genesis-config anchor.json --rpc https://node.example \
  --height "$((TIP_HEIGHT + COUNT))" --count "$COUNT" --out headers.json
```

The `zenon-spv` CLI checks `claimed_genesis` only when it starts from an empty
state, so it accepts either form on resume.

## Evidence for an existing retained window

Use `--proof-only` to emit a bundle for a later
[`--retained-only` query](retained-state-queries.md). This avoids manually
removing the fetched headers. At least one `--commitments` address or
`--segments` range is required. `--checkpoint` is incompatible with this mode;
invalid combinations fail before RPC or output writes. Omitting the flag or
passing `--proof-only=false` preserves the normal header-bundle behavior.

Choose a momentum range overlapping the trusted local window and containing
the requested account blocks' commitments. A target must also have enough
strict-past depth under the query policy. Pinning `--height` to the retained
tip keeps this choice explicit; a newly fetched frontier may already be outside
that window. For example, with the tip height, scan count, account address, and
account heights selected for the application:

```sh
fetch-bundle --proof-only --rpc https://node.example \
  --height "$RETAINED_TIP_HEIGHT" --count "$SCAN_COUNT" \
  --segments "$ACCOUNT:$START_HEIGHT-$END_HEIGHT" --out proof.json

zenon-spv verify-segment --retained-only \
  --state state.json --genesis-config anchor.json proof.json
```

Pass the required protocol profile and producer schedule to the verifier as
usual. The fetcher neither opens nor updates `state.json`; the later query
revalidates that explicitly trusted state and does not write it.

The fetch phase still obtains the usual `count+1` momentum range, recomputes
RPC hashes, and builds flat-content evidence with the same peer, query, count,
byte, timeout, and publication limits. The emitted `headers` array is empty.
`chain_id` and the informational `claimed_genesis` retain their observed RPC
values; neither creates a new trust root. No checkpoint file is exported and
the diagnostics identify the evidence range rather than announce a new anchor.

Fetch success only means candidate assembly succeeded. Even hash-consistent
peer content must match a header in the independently retained state before
it can gain a verification guarantee. Missing commitments or empty matches
do not prove account inactivity, absence, or a zero balance. An unavailable
target or insufficient depth still refuses in the verifier; refresh state
separately when the application needs later headers. This mode does not add
state-value proofs, freshness, canonicality, or consensus finality.

### Explicit confirming momentum heights

When the application has selected the confirming locations, add
`--momentum-heights "$CONFIRMING_HEIGHTS"` to a proof-only collection. The list
must contain 1..1024 canonical positive decimal heights separated by commas,
strictly increasing without duplicates or whitespace. Every height must be in
`(height-count, height]`; a positive `--height` is required. Invalid, empty or
repeated selections fail before RPC or publication. This option is unavailable
for header bundles and checkpoint export.

```sh
fetch-bundle --proof-only --rpc https://node.example \
  --height "$RETAINED_TIP_HEIGHT" --count "$SCAN_COUNT" \
  --momentum-heights "$CONFIRMING_HEIGHTS" \
  --segments "$ACCOUNT:$START_HEIGHT-$END_HEIGHT" --out proof.json
```

The fetcher requests the same informational checkpoint at `height-count`, then
each selected momentum with count 1. It recomputes all returned hashes, binds
every response to its requested height and builds evidence only from selected
momenta. There is no frontier query or automatic discovery of missing locations.
For each peer, all checkpoint and selected-momentum responses share the existing
64 MiB byte budget and one-million nested-content-member budget; each content
list is also limited to 100,000 members. Existing account-segment range budgets,
the overall fetch deadline and encoded-bundle limit still apply separately.
Multi-peer collection reconciles each peer's entire selection with the existing
quorum rules; partial answers from different peers cannot combine into a quorum.

This avoids transferring unrelated momentum rows. It retains the existing
`chain_id`, informational `claimed_genesis` and evidence encoding. When the
selected heights cover every matching content member in the contiguous range,
the emitted proof bytes are identical for the same options. Selecting a subset
changes evidence coverage and makes no completeness or absence claim. The
verifier must still check every requested block against independently retained
headers, depth, explicit policy/schedule and exact consumer expectations; an
omitted confirming height cannot pass a complete segment query.

The node's `confirmationDetail` can locate a candidate, but those RPC extras
are outside the signed account-block preimage. Neither that metadata nor
`numConfirmations` establishes an authenticated location or finality. Select
locations explicitly and preserve every verification and consumer check.

## Output destinations and failures


Bundle and checkpoint destinations must be distinct. Before RPC, the command
resolves parent-directory symlinks and refuses duplicate paths, case-only
aliases, existing hard-link aliases, missing parent directories, and existing
non-regular destinations such as directories, symlinks, or devices. Case-only
aliases are conservatively refused even on case-sensitive filesystems. `-`
means stdout for either output, but may be selected only once.

After encoding, every file is written to a private temporary file in its
destination directory, synced, and closed before any destination is replaced.
Staging failures leave existing outputs unchanged and new outputs absent,
without emitting stdout. Temporary files are cleaned up on normal error returns.
Destinations are rechecked after staging; renamed files have mode 0600 on Unix.
Parent directories are synced after each rename on non-Windows hosts. Any file
destinations are published before stdout.

Each Unix rename replaces one complete file, but the bundle and checkpoint are
**not an atomic pair**. A crash, later rename failure, newly observable filesystem
alias, directory-sync failure, or stdout failure can leave new output visible.
Errors after publication begins report this possibility and do not retry or
roll back automatically. Directory-sync failure leaves durability unconfirmed;
Windows does not receive the Unix rename/directory-sync guarantees. A crash may
also leave a temporary file. Use trusted output directories: path checks do not
provide isolation from concurrent directory replacement or concurrent writers.
After an interrupted run, inspect both artifacts and verify their relationship
before consuming or replacing them.

## Regression evidence

CLI tests serve the pinned node-derived v1 corpus through local HTTP peers,
assert the selected endpoints, load emitted files, and verify their headers
under the synthetic experiment's depth policy. Invalid-input tests assert zero
RPC requests and unchanged existing files or absent new files. No public node
is contacted, and the fetched checkpoint remains an explicit trust assumption.

Synthetic hash-consistent RPC responses exercise repeated-evidence and byte
refusals, asserting unchanged or absent output files. These assembly tests do
not claim valid signatures. Serializer tests compare compact output with the
standard wire encoding, including nil versus empty arrays, optional fields,
exact byte limits, and early termination when the cap is exceeded.

Segment tests serve node-derived synthetic account blocks through local single-
and multi-peer RPC. They cover exact-fit encoding, refusal after a retained
prefix, late RPC errors, cancellation, and stopping later requests. CLI tests
confirm account evidence survives serialization and that late source failures
leave existing outputs unchanged or new outputs absent. Synthetic header
verification does not establish account inclusion or full node validity.

Output tests reproduce path collisions and a bad checkpoint destination before
the fix. Filesystem fault injection covers second-file creation, partial and
short writes, file sync/close, both renames, directory sync, late aliases, and
stdout failure. Tests check preserved bytes during staging, the visible prefix
after publication starts, temporary-file cleanup, and output permissions. These
are local filesystem tests, not power-loss or Windows durability experiments.

Proof-only tests serve the pinned contract-batch corpus through single and
multiple loopback peers, then verify the emitted commitments and all five
embedded blocks against an existing trusted state. They also cover frontier
selection, unchanged default mode, empty targets, forbidden checkpoint outputs,
late account errors, aggregate evidence and encoded-byte limits, and a
hash-consistent peer response whose altered content the retained state rejects.
