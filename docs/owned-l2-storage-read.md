# Read one L2 storage path from a retained owned batch

The reader uses the Phase 1 WASM contract-storage path convention and accepts
one caller-selected contract ID and raw local key. It reviews the original
successful hosted batch archive before selecting its L2 `PostStateRoot`.
The L1 header height, hash and query context are explicit inputs. The
contract, source revision, run, attempt and original archive remain bound by
the existing hosted-result reader. The supplied Actions metadata must come
from a separately selected acquisition. [Phase 1 state model](https://github.com/Zeno-L2/zeno-docs/blob/d74ba1fc4b01583af0daf33a2dedfc84ea2b9419/phase-1/SPEC.md#13-state-model)

The L2 path is `SHA3-256(contract_id || local_key)`, with a 32-byte
contract ID and at most 32 bytes of local key. The verifier uses that
path directly. A recorded `zeno_getProof` result must name the same domain,
numeric batch, post-state root and single path. The reader checks the
canonical proof and preserves absent as JSON null and present-empty as
the empty hex string. Its local value ceiling is 4,096 bytes and the
recorded result ceiling is 64 KiB. Gateway `verified` is a provider field.
The proven batch supplies the post-state root. [Pinned gateway API](https://github.com/Zeno-L2/zeno-executor/blob/a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f/docs/gateway-api.md)

## First recorded read

[Attempt 1](https://github.com/edgepillar/zenon-spv/actions/runs/46148797542/attempts/1)
records an accepted chain-69 BatchEntry for domain 1, batch 0 at L1
H126. That entry commits the zero L2 post-state root. The reader checked
absence at local key `0001` for the explicitly declared `11…11` contract-ID
probe. These bytes select a test path. The source did not identify them as
the deployed vault. The path was
`60b8073d7cee456c7eb5e738b72fc6c84227560337ee22a52ff7136bd6588789`.
The locally derived canonical proof was 99 bytes with SHA-256
`7dc70212489476ae922164f665ae58ceb9abc5a31d81eb148b665fce8dde34c8`.
The selected H126 read succeeded and changing the requested height to H127
refused to use the archive. The check reused the original ZIP and made zero
RPC requests. [Accepted BatchEntry record](typed-query-evidence-2026-11-27.md#successful-owned-batchentry-query-on-28-november)

Run the bounded reader with the retained original ZIP and metadata files:

```sh
python3 -I -B tools/owned-devnet-query/review_l2_storage.py \
  --archive "$ARCHIVE" --run-metadata "$RUN_METADATA" \
  --jobs-metadata "$JOBS_METADATA" --artifact-metadata "$ARTIFACT_METADATA" \
  --contract tools/owned-devnet-query/reference-gas-renewal-1-contract.json \
  --expect-source-revision c64f5453521f4f334bcb6205bbe00d9adfed3980 \
  --expect-contract-sha256 7af671795d7a9a97d57432ce1b38d490580340e7b844a083298dbcaf8a5c4fe0 \
  --expect-run-id 46148797542 --expect-artifact-id 15265652595 \
  --expect-height 126 \
  --expect-header-hash fe3bca70f680be2400fdf2082d7e9c314d11aafbcca7f36d98cf20ecf44a5a28 \
  --expect-query-context a77be5099b5e10d71da0a6f2b3625de7080ba9905c3a46d2dc0991adb65ee32b \
  --contract-id 1111111111111111111111111111111111111111111111111111111111111111 \
  --local-key-hex 0001 --empty-root
```

Use `--proof-result` with a separately retained one-path result object for a
gateway witness. The numeric batch and independently derived path are set in
the collection request. An unavailable or pruned witness remains a refusal.
The explicit `--empty-root` mode only accepts a proven zero commitment and
reports the proof origin as `local_empty_commitment`.

## Read the storage path in the native CLI

A caller with verified configuration and proofs from a different selected
batch can use the ordinary read-only three-row CLI. The two L2 file options
are paired and belong to the query command. Select the L1 request, both
context pins, and the contract ID and local key independently of the proof
provider. A raw storage request contains `contract_id` and `local_key_hex`,
both lowercase hex. The ID is 32 bytes and the local key is at most 32
bytes. The typed vault form below derives that key in the verifier.

Either form can add a local `profile` object with `version`, `max_proof_bytes`,
`max_value_bytes` and `max_siblings`. Version 1 requires a proof cap between
99 and 12,391 bytes, a value cap from 1 to 4,096 bytes and a sibling cap from
0 to 256. Zero siblings permits only proofs with no encoded siblings. Legacy
requests without a profile use the previous maximum limits. An explicit
profile must specify every field and satisfy the local ceilings.

```sh
zenon-spv query-experimental-batch-context \
  --config "$CONFIG" --request "$L1_REQUEST" \
  --expect-header-context "$HEADER_CONTEXT" \
  --expect-query-context "$QUERY_CONTEXT" \
  --l2-storage-request "$L2_REQUEST" --l2-proof-result "$L2_WITNESS" \
  "$L1_PROVIDER"
```

The L2 witness file contains the result object from one numeric-batch
`zeno_getProof` read. The native CLI first verifies the three L1 rows with
the configured header and then checks the one path against the
`PostStateRoot` of that exact proven BatchEntry. The selected domain, batch,
root and locally derived path must match the result object. A successful
report adds `l2_storage` with the bound identity, presence, raw value and
proof digest. Present-empty is `""` and proven absence is `null`. The core
binds the L2 query to the accepted three-row result before checking the proof.
The gateway result is decoded under the selected byte limits before the
verifier folds the proof under the same byte and sibling limits.
A JSON null witness is unavailable and returns exit 2. A mismatched identity
or invalid proof returns exit 1. These outcomes carry no typed result or L2
storage claim. The optional inputs are capped at 2 KiB and 64 KiB. This
path has the same experimental trust assumptions and performs zero RPC
requests. [Three-row CLI contract](experimental-batch-context-query.md)
[Gateway proof response](https://github.com/Zeno-L2/zeno-executor/blob/a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f/internal/gateway/api.go#L517-L532)

To reuse an exported trusted checkpoint, also supply `--trusted-state`
and the independently selected `--expect-state-sha256`. Keep both context
pins and the selected query height and tip. The bundle can carry the three
L1 witnesses with an empty `momentums` array when the checkpoint already
covers the selected range. The checkpoint requires trusted local provenance.
[Checkpoint export and resume](experimental-checkpoint-export.md)

The native replay used the original chain-69 L1 rows from attempt 1 and a
locally derived canonical L2 proof for the proven empty commitment. It
reproduced the original three-row result with all 17 gateway fields
matching. The compiled CLI accepted the selected probe's absence, rejected
the same proof with a different batch identity and refused a null witness.
The nonzero-batch membership and present-empty controls use independent
single-leaf byte oracles. A recorded positive vault witness remains a
separate input. [Chain-69 artifact](https://github.com/edgepillar/zenon-spv/actions/runs/46148797542/attempts/1)

## Collect and read one Phase 1 vault balance

Select the deployment independently of the gateway proof. This reader
uses the pinned SDK example vault interface. The operator supplies the
contract ID of a deployment with that interface and selects the L1
account and token before fetching proof bytes. The storage proof binds the
selected path to a root. Deployment provenance and the installed code's
interface are separate inputs.
[Pinned vault interface](https://github.com/Zeno-L2/zeno-contract-sdk-rs/blob/bc1548d75473797f24bb3eb79f5594969c596e39/examples/vault/artifacts/vault.interface.json)

Use this alternate storage request shape with the same
`--l2-storage-request` option. All values are lowercase hex with no
prefix. The contract ID, L1 account and ZTS identifier use 32, 20 and
10 bytes respectively.

```json
{
  "contract_id": "<64 hex digits>",
  "vault_balance": {
    "account_hex": "<40 hex digits>",
    "token_standard_hex": "<20 hex digits>"
  },
  "profile": {
    "version": 1,
    "max_proof_bytes": 8327,
    "max_value_bytes": 32,
    "max_siblings": 256
  }
}
```

Select the same numeric domain and batch used by the L1 query. Collect
one candidate proof for the chosen path.

```sh
fetch-bundle experimental-vault-balance \
  --rpc "$ZENO_GATEWAY" --domain-id "$DOMAIN_ID" --batch-id "$BATCH_ID" \
  --contract-id "$CONTRACT_ID" --account-hex "$ACCOUNT_HEX" \
  --token-standard-hex "$TOKEN_STANDARD_HEX" > "$L2_WITNESS"
```

The collector derives the path and issues one bounded
`zeno_getProof(domainId, [path], batchId)` request. Use the witness file
after a successful process exit. An unavailable or pruned batch returns
exit 2 and supplies no witness. A response for a different batch, domain
or path is refused. For a pinned nonzero candidate root, pass
`--expect-post-state-root "$POST_STATE_ROOT"` using the independently
selected lowercase 32-byte hex value. The collector refuses a different
root before writing witness bytes. The offline CLI gets root authority
from its accepted L1 `BatchEntry` and derives the path from the separate
request.
[Pinned gateway API](https://github.com/Zeno-L2/zeno-executor/blob/a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f/docs/gateway-api.md)

The SDK maps the L1 account to
`SHA3-256("L1_CALLER:" || account)` and left-pads the ZTS with 22 zero
bytes to obtain the asset ID. The vault local key is
`SHA3-256(0x01 || caller_hash || asset_id)`. A successful typed report
adds `l2_storage.vault_balance`, which names the selected account, token,
interface digest and decimal `amount_base_units`. A present balance
requires exactly 32 bytes of big-endian unsigned value. A proven absent
leaf keeps `present: false` and `value_hex: null`, with a typed amount of
zero under the pinned vault interface. Missing witness bytes leave the
amount unavailable.
[Pinned caller codec](https://github.com/Zeno-L2/zeno-client-ts/blob/e9e02d8b12fa4053b8d19b1a4d6257d933bfdc0a/src/derive.ts#L21-L23)
[Pinned balance caller](https://github.com/Zeno-L2/zeno-devnet/blob/cf1c9c0e0f0ca3b257bdbd019c5589c2c27f748f/flows/lib.ts#L475-L480)

The compiled local check used the original H126 L1 evidence and a
locally generated empty-commitment proof served by a loopback gateway.
The collector and verifier matched the selected vault probe and returned
a typed zero for its proven absence. A changed token refused the
witness. A pruned batch supplied no proof. The present u256 control used
an independent single-leaf oracle, and a present-empty leaf refused the
vault value decoding.

## First positive post-deposit read

The retained attempt 1 archive ends with batch 0 at H126 and a zero L2
commitment. The indexed requests cover 38 L1 JSON-RPC calls and the archive
records both fixture command exits. A positive replay needs additional
evidence from the L2 gateway and the selected deployment.
[Retained attempt](typed-query-evidence-2026-11-27.md#successful-owned-batchentry-query-on-28-november)

The D3 runner selects batch 0 and stops the gateway and executor before
its final L1 provider capture. A new owned D4 attempt needs a reviewed
capture contract that selects an eligible batch and retains the L2 proof
before shutdown. An existing read-only capture can supply the same inputs.
[Archived batch selection](https://github.com/edgepillar/zenon-spv/blob/c64f5453521f4f334bcb6205bbe00d9adfed3980/tools/owned-devnet-query/model.py#L60-L70)
[Archived capture order](https://github.com/edgepillar/zenon-spv/blob/c64f5453521f4f334bcb6205bbe00d9adfed3980/tools/owned-devnet-query/runner.py#L330-L345)
[Gateway and executor shutdown](https://github.com/edgepillar/zenon-spv/blob/c64f5453521f4f334bcb6205bbe00d9adfed3980/tools/owned-devnet-query/engine.py#L584-L588)

1. **Select one deployment and account.** Record the chain, domain,
   component source revisions, successful deployment finalize receipt or
   authenticated deployment record, actual deployed `contract_id` and
   deployed module and interface digests. The deploy input binds the
   original SDK vault WASM hash. The deploy and deposit receipts bind
   the hash derived by the pinned executor after metering. Check the
   deploy return bytes in original-then-instrumented order against the
   receipt return hash. Match the interface to the pinned SDK vault.
   Record the account and ZTS independently and derive
   the balances key and proof path before requesting a witness.
   [Finalize receipt](https://github.com/Zeno-L2/zeno-devnet/blob/cf1c9c0e0f0ca3b257bdbd019c5589c2c27f748f/flows/lib.ts#L448-L459)
   [Pinned vault interface](https://github.com/Zeno-L2/zeno-contract-sdk-rs/blob/bc1548d75473797f24bb3eb79f5594969c596e39/examples/vault/artifacts/vault.interface.json)
   [Pinned executor deploy derivation](https://github.com/Zeno-L2/zeno-executor/blob/a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f/plugins/wasm/deploy.go#L171-L234)
2. **Freeze one numeric batch.** Record the successful deposit receipt,
   its transaction and input identity, domain, vault, account and asset.
   Select one retained numeric batch with a nonzero candidate
   `PostStateRoot` and record its link to the deposit before requesting
   the proof. Require the receipt's input index to match its gateway index
   and fall within the selected batch's input range. Derive the expected
   base-unit balance from the selected
   fixture's initial balance and deposit amount when available. Receipt
   data selects the experiment's deposit and batch.
   [Pinned deposit flow](https://github.com/Zeno-L2/zeno-devnet/blob/cf1c9c0e0f0ca3b257bdbd019c5589c2c27f748f/flows/deposit.ts#L16-L31)
3. **Capture while the gateway retains the batch.** Use
   `experimental-vault-balance` with the chosen numeric batch and
   `--expect-post-state-root "$POST_STATE_ROOT"` while the gateway still
   retains the batch. Capture can run before the L1 header window is ready.
   Retain the original `zeno_getProof` result and the
   request and exit/completeness records. An unavailable or pruned
   batch ends the selected attempt. A replacement batch needs a new
   explicit selection.
   [Pinned gateway retention and proof API](https://github.com/Zeno-L2/zeno-executor/blob/a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f/docs/gateway-api.md#L5-L9)
4. **Bind the saved witness to the L1 result offline.** Capture the
   selected L1 query height/hash, accepted tip, independent anchor, profile,
   producer schedule and both context pins. Run the CLI above with the
   typed profile in the example. The 8,327-byte cap covers the 32-byte
   value, framing and up to 256 encoded siblings. Verify all three L1
   rows at the selected header. Match the saved witness's domain, batch,
   derived path and root to the proven BatchEntry. Require the gateway batch's
   first and last input sequence values to match the proven BatchEntry.
   Retain the source
   revisions, archive digests, accepted L1 envelope and CLI output for
   this attempt. [Three-row query contract](experimental-batch-context-query.md)

The acceptance record needs exit 0, `l2_storage.present: true`, a canonical
proof of an exact 32-byte value and a positive typed `amount_base_units`.
Compare the exact amount with the independently determined fixture
expectation when one is available. A zero root, absent or zero value, or
unavailable, inconsistent or pruned witness leaves this gate open. Keep
the gateway available through evidence collection. An owned fixture
requiring new deployment or deposit signatures needs separate authorization.

The owned runner selects the positive read with the reviewed reference-gas
renewal contract and an explicit `vault_selection` dispatch input. Supply a
JSON object with format `owned-devnet-positive-vault/v1`, the independently
selected `fixture_account` and its `l2_chain_id`. The runner retains the
witness while the gateway serves the deposit batch and carries its numeric
identity into the L1 query. The closed-ledger oracle and the vault-capable
consumer each use their own source and archive pins. The archive reader
rederives the deployment and deposit identities from the complete public
observation line retained in the fixture-output record. The record binds
that line to the selected capture and the completed command's stdout pin.
The archive retains the observation line and the indexed JSON evidence.
The reader then checks the original gateway responses, the three accepted
L1 rows and the exact typed vault amount.

For one isolated chain-69 attempt, use the previous experiment's planning
bounds of 50 minutes, at most 8 GiB of new disk use and at least 19 GiB
free at start. Stop at the first complete positive result or the cap.
The positive read has the same experimental
configured-header and deployment trust scope. Execution correctness,
settlement, release and spendability are separate gates.
