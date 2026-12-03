# R1: representative state inventory and measurement intake

Status: collection procedure and acceptance inputs, **not a collected dataset**.
R1 is the representative inventory needed by M2/M4 in the
[native roadmap](native-roadmap.md). The existing
[candidate commitment contract](state-root-candidate-contract.md), v3 codec and
bounded proof primitive remain the starting point. This procedure does not
choose a protocol profile or enable state values.

The separate [read-only frontier exporter](../tools/ledger-export/README.md)
can prepare that stream from an owner-selected consistent immutable LevelDB
copy using the explicitly selected node storage layout and full momentum
height/hash. Its write-free storage adapter does not launch a node or make the
copy consistent. A completed export still needs the provenance, independent
selection and representative-data assessment below. No real dataset is supplied
by the controlled fixtures.

The export tool's bounded completion consumer reconciles separately captured
actual exit, completeness and stdout pins before supplying inventory selection
fields. Feed the same retained stream to inventory and preserve all four
receipts by reference. Producer counts remain observations to recount, not
independent expectations of network state. No completion result authenticates
provenance, snapshot completeness or representative-data acceptance.

The separate [bounded stream transport tool](../tools/ledger-transport/README.md)
can describe that retained stream with ordered chunk hashes and check a selected
manifest plus transfer in one pass. It creates no chunk or reconstructed payload
files. Manifest, whole-stream and full Momentum pins remain separately selected;
transport integrity does not establish record syntax, data provenance, snapshot
completeness, a reconstructed StateRoot or owner acceptance. For a completed
export, the [combined transport and inventory handoff](../tools/ledger-export/README.md#check-the-transport-manifest-during-the-recount)
can perform both checks in one read of the retained stream. A standalone
transport check still leaves the independent raw-stream inventory to run.
The same framed handoff can also
[compare a selected candidate L1 projection root](../tools/ledger-export/README.md#compare-the-candidate-l1-projection-during-the-recount)
without a second payload scan. The projection compares the raw frontier record
and derives the balance/storage root as `MATH_ONLY`. Accepted-header binding,
excluded-state provenance and production import remain separate gates.

After an interrupted transfer, the [selected-range commands](../tools/ledger-transport/README.md#verify-only-the-missing-range)
derive offsets from the same pinned manifest and verify replacement chunks
without re-reading the retained ranges. Use [`plan-ranges`](../tools/ledger-transport/README.md#plan-several-missing-ranges)
for disjoint gaps. Pin the manifest separately and bind it to the completed
export's frontier, provenance and whole-stream digest. Different provenance can
accompany identical chunk and stream hashes. The recount checks the provenance
before opening fragments.

Feed the verified pieces in order to the [retained fragment recount](../tools/ledger-export/README.md#recount-directly-from-retained-fragments).
It checks the complete transport digest and recounts the stream directly from
the pieces. Compare its optional projection report with the independently
selected header using the [experimental snapshot root check](typed-state-roadmap.md#experimental-snapshot-root-comparison).
A trusted local checkpoint can supply the retained headers under the same
context and depth requirements.

An offline rehearsal on source `677f327` withheld and restored two 1,024-byte
ranges from the retained chain-69 H3 reconstruction. The recount matched the
previous report byte for byte across 99 records and 15 chunks. The [packaged
macOS verifier](https://github.com/edgepillar/zenon-spv/actions/runs/46998057742)
from the same source tree matched the H3 root from the pinned H4 checkpoint.
The recount refused an incomplete plan, exchanged equal-length fragments and a
manifest with identical chunk digests under different provenance. The original
fixture outcome remains `UNKNOWN`.

The [bounded effective ledger inventory tool](../tools/ledger-inventory/README.md)
can inspect a separately selected ordered put stream without keeping a key map
or copying the export. It checks selection pins, reports prefix/size counts and
reports explicit UNKNOWN/refusal boundaries. It does not establish the stream's
ledger domain, consistency, snapshot completeness or representativeness; the
real node/export and acceptance inputs below remain necessary.

The separate [archive directory observer](../tools/ledger-transport/README.md#observe-an-archive-directory-before-acquiring-its-payload)
can check a selected bounded ZIP/ZIP64 tail before allocating a full source
archive. It opens no member payloads and records directory sizes as unverified
claims. It neither checks the whole-archive digest nor supplies the immutable
copy, consistency or full momentum selection needed by the exporter. This step
is optional when a suitable consistent export is supplied directly.

### Current public archive observation

On 2026-10-26, a separately retained 1 MiB final range of the
[advertised bootstrap archive](https://hypercore.nyc3.digitaloceanspaces.com/bootstrap/2026-09-01/bootstrap-20260901010001.zip)
was observed with conditional HTTP range/length checks. Its selected archive
length was **8,776,709,473 bytes**. The retained tail's SHA-256 is
`74f13d3f117567ec2283837d98d6d61915047f19783fe0df3a82f9abd798c323`.
The complete ZIP64 directory declares 8,320 members:

| Group | Ordinary files | `.ldb` files | Declared unpacked bytes |
| --- | ---: | ---: | ---: |
| `backup/nom.bak` | 7,095 | 7,088 | 10,720,393,261 |
| `backup/consensus.bak` | 1,196 | 1,189 | 2,273,364,840 |
| `backup/network.bak` | 26 | 19 | 37,590,989 |

There are also three directory entries. Each group declares one `.log` and one
`MANIFEST-` file. These observations agree with the independently reported
[directory inspection](https://github.com/edgepillar/zenon-spv/issues/270#issuecomment-6406362170).
No whole archive, member CRC or decompressed data was verified. Nonempty WAL
names do not establish whether the publisher stopped the node. The capture
method, network/genesis, full frontier and producer revision remain unqualified;
this is **not a collected or accepted R1 dataset**.

Use the observation to prepare a conservative allocation, not to authorize a
database read or trust a recovery. A single complete archive plus only the
declared ledger extraction and an independently charged working clone totals
30,217,495,995 logical bytes before export, metadata/failure margin, free-space
floor and other reservations. A 16 GiB export cap is a provisional upper limit,
not an estimate of the actual export. Do not extract the other database groups
unless a separately selected operation needs them, or assume APFS sharing
reduces logical quota charges. Enforce actual acquisition/extraction limits
independently of directory claims.

### Owner-supplied restore points

The reviewed `nomctl` source at `9278f09` selects the public bootstrap archive
above and assigns snapshot production to a separate service. The restore
path checks the archive against its sidecar and checks the member layout.
Obtain the public archive's capture provenance from its publisher.
[Bootstrap configuration](https://github.com/0x3639/nomctl/blob/9278f099f345ecbfefa041074b02fd18d48ab339/internal/config/config.go#L51)
· [Bootstrap guide](https://github.com/0x3639/nomctl/blob/9278f099f345ecbfefa041074b02fd18d48ab339/website/docs/guide/bootstrap.md#L36-L38)

An existing complete restore point is another candidate when its owner
authorizes use. The reviewed capture path selects the binary before stopping
the node, stops the node before copying the data, and records the saved
binary SHA-256 with any available version and commit. Have the owner confirm
which binary served the captured ledger. Retain the complete capture record,
archive byte count and digest, and select the network, genesis and full
ledger frontier height and hash independently. Keep local paths and labels
private.
[Capture ordering](https://github.com/0x3639/nomctl/blob/9278f099f345ecbfefa041074b02fd18d48ab339/internal/backup/backup.go#L195-L230)
· [Restore-point metadata](https://github.com/0x3639/nomctl/blob/9278f099f345ecbfefa041074b02fd18d48ab339/internal/backup/restorepoint.go#L24-L43)

### Select the raw-ledger directory

The reviewed `9c71ae8` and `2835c43` node revisions open the raw ledger below
the data directory's `nom` child and select the effective frontier using
physical prefix `55`. For those layouts the archive member paths begin with
`./nom/` in a `nomctl` restore-point tar and `backup/nom.bak/` in the
observed bootstrap ZIP. Bind the mapping to the selected producer revision
and verify the archive layout before staging.
[Exporter reference node](https://github.com/digitalSloth/go-zenon/blob/9c71ae82fc983e16f914ae085d4034030c8ebe3b/zenon/zenon.go)
· [Reference-gas node](https://github.com/digitalSloth/go-zenon/blob/2835c436b197fece5c76adf4ba8dc1decca2e3ea/zenon/zenon.go#L34)

For a raw-ledger-only export, retain the whole `nom` directory. Select its
ordinary files, including `CURRENT`, the referenced manifest, journals,
tables and `LOCK` when present. Check member identities and bytes within the
declared limits, then open only the verified immutable copy for read-only
export. The reference-gas node's separate `statetree` is derived input for a
separate operation. [Exporter input contract](../tools/ledger-export/README.md#select-and-retain-inputs-first)

A local rehearsal rebuilt a small LevelDB fixture from retained H3 logical
records in the restore-point layout. It staged four ledger files totaling
15,183 bytes. The CI-built read-only exporter checked the selected H3 height
and hash and produced the same 99 records and 14,896 bytes as the retained
stream. The staged ledger files' identities and bytes matched after export.
This rehearsal exercised the reconstructed fixture. Representative capture
and full-node restore still require their own evidence.
[Exact exporter artifact](https://github.com/edgepillar/zenon-spv/actions/runs/45938634780/artifacts/15171727047)

## Declare the sample before collection

The node/operator and consumer owners must select and record:

1. Network, chain/genesis identity, exact momentum height **and hash**, and the
   independent source or declared operator trust for that selection. A testnet
   experiment can use one operator; its results cannot claim independent network
   acceptance merely because several RPC replies agree.
2. Node commit/tree, applied patch identity, build command, binary digest,
   toolchain, database backend/version and export/read-view format. Keep the
   original raw-ledger view distinct from derived trie nodes and version metadata.
3. A complete, consistent raw-ledger snapshot/export identity, digest, byte count
   and actual completion record. Select a finite height range and sampling rule
   separately for churn; a patch stream is not a complete state inventory.
4. CPU model/core limit, RAM, storage type, free-space floor, concurrency, retained
   window, import/rebuild/query deadlines, and byte/I/O/network budgets. Specify
   each measurement's accounting scope and rejection threshold before execution.
5. The intended consumer operation and load: typed balance proof, transport,
   import or recovery. Declare key/value/proof limits as provisional measurement
   bounds until the protocol owners accept them.

Use an owner-provided consistent export/read view, or a separately approved
immutable copy with known consistency. Do not open a live writable database or
copy active files as though they were a consistent snapshot. Keep raw data,
endpoints and operational identifiers private. Public findings can refer to
sanitized source, snapshot and report digests without publishing private paths.

Use registered disposable scratch and protected input/report references through
the approved task-storage manager. Set allocation/task quotas in advance and
retain the production free-space floor plus reservations. Preserve each actual
failed or interrupted attempt; label incomplete output UNKNOWN. Reuse verified
inputs and small manifest references instead of making another dataset archive.

## Inventory the effective raw keys

Count distinct final keys in the consistent logical ledger view. Do not count
physical LevelDB records, internal trie nodes, repeated writes or version metadata
as distinct balance leaves. Record the following families separately, with
unknown prefixes and malformed widths in their own buckets:

| Raw family | Inventory treatment |
| --- | --- |
| `03 || address[20] || 03 || token[10]` | Exact 32-byte typed balance keys; count tokens/addresses under the declared sampling/privacy policy. |
| Balance-prefixed keys of other lengths | Separate bucket; the candidate fold's minimum 22-byte prefix check is wider than the typed balance query. |
| `03 || address[20] || 04 || storage_key` | Candidate committed contract storage; record actual suffix lengths and payload sizes. |
| `03 || address[20] || 05` | Excluded plasma state; inventory but do not authenticate it from a balance proof. |
| `03 || address[20] || 00` | Excluded account frontier identifier. Account-local `06`/`07` receive indexes are separate families. |
| Top-level `04 || address[20] || ...` | Excluded mailbox/pending-send state. |
| Top-level `08 || ...` | Excluded ZNN balance index. |
| Remaining namespaces | Preserve counts, size distributions and classification uncertainty; never silently drop them. |

Record count, total key/raw-value/encoded bytes, minima/maxima, declared size
buckets and the quantile method for each family. State whether encoded size
means export wire bytes, proof encoding, logical tree bytes or physical database
allocation. Those quantities are not interchangeable.

Keep a present 32-byte zero balance, a raw present-empty value, an absent key and
an explicit delete distinct. The candidate L1 applier turns an empty Put into a
delete; the generic SMT's present-empty behavior is a different operation.
Record values above 32 bytes without truncation and leave the protocol value
range unresolved until independently specified.

For churn, bind every ordered patch to its complete momentum identifier. Count
inserts, changed values, deletes, unchanged writes and duplicate keys separately,
with before/after cardinality and byte totals. Record missing ranges, replay order
and patch completeness. A few chosen keys or a genesis export cannot establish
representative network churn.

## Measure the declared pipeline, then decide

| Measurement | Required evidence and limit |
| --- | --- |
| Inventory | Actual completion and complete input identity, per-family logical counts/bytes, exclusions and consistency method. |
| Rebuild | Fresh derived tree from the declared projection; wall/CPU time, scoped allocations/RSS, I/O, peak logical and allocated disk, reconstructed root and actual exit. |
| Transport/import | Exact manifest/chunk digests and byte caps, complete reconstruction, rejected/incomplete chunks and interruption/restart behavior. |
| Retention/reorg/reopen | Full height/hash binding, retained/pruned versions, declared depth/window, rollback and fresh-process recovery, including rejected wrong identifiers. |
| Proof service | Selected key distribution, request/proof/batch byte caps, concurrency, latency and memory accounting; actual errors and refusals. |
| Activation | Separately accepted profile and authenticated activation inputs, then pre/boundary/post behavior on the selected node. Inventory alone cannot qualify this row. |

Retain actual commands, inputs, exits and measurement boundaries. Process-lifetime
RSS cannot be labeled an isolated operation's allocation; a component timing
cannot be labeled whole-pipeline latency. A cached/replayed result is not a fresh
native run. Synthetic fixtures and the existing 19,257 source-genesis leaves or
16,384 selected proof pairs retain their narrower provenance.

A transport/chunk SHA-256 proves the selected bytes arrived intact; it is not the
SMT root. Rebuild the exact agreed projection first. Compare its root with the
owned accepted header/context only after the profile and authority gates pass.
Excluded plasma/frontier/mailbox/index state needs its own trusted or derived
provenance for a usable snapshot; the partial root cannot authenticate it or
establish spendability.

Snapshot framing, caps, consistency and import interruption work may proceed
before root activation with explicit trust. Keep that delivery separate from
authenticated root admission. Likewise, ordinary read/Stop observations that
remain INCONCLUSIVE do not become passing by replaying their records.

## Minimal intake record

This illustrative record declares missing inputs. It is not output from an
implemented exporter or proof of collection. Fill the nullable fields from the
selected real operation, retain source-bound reports for every attempt, and
record the owners' actual decisions separately.

```json
{
  "status": "INPUTS_REQUIRED",
  "network_genesis_identity": null,
  "momentum": {"height": null, "hash": null},
  "node": {"revision": null, "tree": null, "binary_sha256": null},
  "raw_export": {"format": null, "sha256": null, "bytes": null, "complete": false},
  "selection_and_consistency_provenance": null,
  "churn_range_and_sample_rule": null,
  "hardware_and_accounting_scope": null,
  "limits_and_thresholds": null,
  "protected_report_references": [],
  "representative_dataset_accepted": false,
  "profile_agreed": false,
  "activation_authenticated": false,
  "state_value_acceptance_enabled": false
}
```

R1 is ready for decision only when the declared dataset is complete and its
representativeness, accounting and provenance have been assessed. Report which
domain, encoding, retention and resource decisions the measurements support and
which remain open. Keep M2 agreement, M3 accepted-header flow, M4 workload
qualification and M5 independent review/distribution as separate exits. No
calendar estimate or successful CI run substitutes for those decisions.
