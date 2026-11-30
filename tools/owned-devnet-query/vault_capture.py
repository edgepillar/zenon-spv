# SPDX-License-Identifier: GPL-3.0-only
"""Prepare and read observations from the pinned Phase 1 deposit fixture."""

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from artifacts import api_json
from model import FIXTURE_OUTPUT_BYTES, Refused, canonical, exact_keys, require, same
from query_checks import H, address_bytes, hex_bytes, membership, uint
from process import regular_pin
from review_l2_storage import gateway_witness

DEVNET_REVISION = "cf1c9c0e0f0ca3b257bdbd019c5589c2c27f748f"
LIB_PIN = (24841, "e70394b06701bfa56eb124d671412880f36b0cdb23605624f781117fd79ce0ba")
DEPOSIT_PIN = (977, "3045d3fca9e73dd65eb3887298f8120dd3b1518237cfb0670f25b0c0bda81938")
OVERLAY_PINS = {
    "d4-observed-lib.ts": {
        "bytes": 24939, "sha256": "1eb3a78ee3480b8a7f39af5966b9be4d004db42f94ba14c72c665dc8ba0d1ae5",
    },
    "d4-observed-deposit.ts": {
        "bytes": 1441, "sha256": "a2c6728ff8d2c1564a75c0d0d69456d851eaf8152ea807f453483555fb577613",
    },
}
MARKER = b"D4_VAULT_SELECTION "
# Vault WASM before and after the pinned executor adds metering.
VAULT_CODE = "f7de3e6f84434ce1ade0c45d91c0720c36d2892db3eef80c1e742717753569ff"
VAULT_INSTRUMENTED_CODE_HASH = "cc946c05a402695feeaba607b089bf1a781f8efcbd3750fc173b9f93d276e300"
VAULT_INTERFACE = "26f4d8c1b1d1cbf9dcf2ed4d99fcbc4b8e81af5bfb476c756bfd99b759fefba9"
CREDIT = "100000000"
ZNN_TOKEN = "14e66318c6318c6318c6"
OUTPUT_CAP = FIXTURE_OUTPUT_BYTES
MARKER_CAP = 2048
OBSERVATION = b"""    if (tag === "latest") {
      console.log("D4_VAULT_SELECTION " + JSON.stringify({
        format: "owned-devnet-vault-sends/v1",
        sender: user.address.toString(),
        deployment_send_hash: vault.finalizeSendHash.toString(),
        deposit_send_hash: deposit.sendHash.toString(),
        contract_id: vault.contractId.toString(),
        code_hash: vault.codeHash,
        deposit_amount_base_units: ONE_ZNN.toString(),
      }))
    }
"""


def pin(raw):
    return len(raw), hashlib.sha256(raw).hexdigest()


def replace_once(raw, old, new):
    require(raw.count(old) == 1, "vault_fixture_source_anchor")
    return raw.replace(old, new, 1)


def observation_sources(lib, deposit):
    """Derive two sibling files from exact originals without changing their sends."""
    require(pin(lib) == LIB_PIN and pin(deposit) == DEPOSIT_PIN, "vault_fixture_source_pin")
    lib = replace_once(lib, b"export interface Tracked {\n",
                       b"export interface Tracked {\n  readonly sendHash: Hash\n")
    lib = replace_once(lib, b"  const tracked: Tracked = {\n",
                       b"  const tracked: Tracked = {\n    sendHash,\n")
    lib = replace_once(lib, b"export interface Vault {\n",
                       b"export interface Vault {\n  readonly finalizeSendHash: Hash\n")
    lib = replace_once(lib, b"return { iface, codeHash, contractId, deployFee: plan.fee }",
                       b"return { iface, codeHash, contractId, deployFee: plan.fee, finalizeSendHash: hash }")
    deposit = replace_once(deposit, b'from "./lib.js"', b'from "./d4-observed-lib.js"')
    deposit = replace_once(deposit, b"    await deposit.at(tag)\n",
                           b"    await deposit.at(tag)\n" + OBSERVATION)
    return {"d4-observed-lib.ts": lib, "d4-observed-deposit.ts": deposit}


def observation_line(raw):
    """Extract the unique complete public fixture observation."""
    require(type(raw) is bytes and len(raw) <= OUTPUT_CAP, "vault_fixture_output_cap")
    lines = raw.split(b"\n")
    marked = [line for line in lines[:-1] if line.startswith(MARKER)]
    require(len(marked) <= 1, "vault_fixture_duplicate_observation")
    return marked[0] + b"\n" if marked else None


def observed_sends(raw):
    """Use only a unique complete marker, even when a command is still running."""
    line = observation_line(raw)
    if line is None:
        return None
    data = api_json(line[len(MARKER):-1], MARKER_CAP)
    exact_keys(data, {"format","sender","deployment_send_hash","deposit_send_hash","contract_id",
                      "code_hash","deposit_amount_base_units"}, "vault_fixture_observation_fields")
    require(data["format"] == "owned-devnet-vault-sends/v1", "vault_fixture_observation_version")
    address_bytes(data["sender"])
    for name in ("deployment_send_hash", "deposit_send_hash", "contract_id"):
        require(any(hex_bytes(data[name],32)), "vault_fixture_observation_zero_hash")
    require(data["deployment_send_hash"] != data["deposit_send_hash"], "vault_fixture_observation_sends_differ")
    require(data["deposit_amount_base_units"] == CREDIT and data["code_hash"] == VAULT_CODE,
            "vault_fixture_code_or_amount_differs")
    return data


def capture_selection(raw, sender, l2_chain_id):
    """Pair observed send identities with the independently selected fixture."""
    observation = observed_sends(raw)
    require(observation is not None, "vault_fixture_observation_unavailable")
    require(observation["sender"] == sender, "vault_fixture_sender_differs")
    address_bytes(sender)
    require(any(hex_bytes(l2_chain_id,32)), "vault_fixture_l2_chain_selection")
    sends = {}
    for label in ("deployment","deposit"):
        identity = observation[label + "_send_hash"]
        # Settlement registers the source account block by its original send hash.
        sends[label] = {"send_hash":identity, "source_account_block_hash":identity, "sender":sender}
    return {"format":"d4-vault-read-selection/v1","l1_chain_id":69,"domain_id":1,"l2_chain_id":l2_chain_id,
            "contract_id":observation["contract_id"],"code_hash":VAULT_CODE,"interface_sha256":VAULT_INTERFACE,
            "deployment":sends["deployment"],"deposit":sends["deposit"],
            "token_standard_hex":ZNN_TOKEN,"initial_amount_base_units":"0","deposit_amount_base_units":CREDIT}



BASE_CONTRACT_SHA256 = "7af671795d7a9a97d57432ce1b38d490580340e7b844a083298dbcaf8a5c4fe0"
CONSUMER_SOURCE = "a2e99c13c8d963931ff594360cff5ba4b601aa0f"
CONSUMER = {
    "archive": {
        "bytes": 19708444,
        "sha256": "ff65b41ef35a6ac4096286257953c5636b176798d39c5d2dec5b21b814cde34a"
    },
    "artifact_id": 15320073960,
    "binaries": {
        "fetch-bundle": {
            "bytes": 9539975,
            "sha256": "4f7aceff37c42b6801ad9c1e327d3dc0b6e4fe04b69c101bb9d98cd45fbeee5d"
        },
        "zenon-spv": {
            "bytes": 10348443,
            "sha256": "ff8b3a2ea99b789c2d96bf0e2e7a82ee215216b088aa8e6f24519eb4f771c697"
        }
    },
    "decoded_tar": {
        "bytes": 55603200,
        "sha256": "581f1154c59a8c8ef910607ba63130bde9bf2d2d86d300c121f852371f6e0e30"
    },
    "payload": {
        "bytes": 19708292,
        "filename": "candidate-v1.tar.xz",
        "sha256": "ce0c0a8abe4b0411caa2b2a04b1add4168b550018f5b0ba4aa9f67f9a4e93562"
    },
    "run_attempt": 1,
    "run_id": 46284803714
}

PROFILE = {"version": 1, "max_proof_bytes": 8327, "max_value_bytes": 32, "max_siblings": 256}
PROOF_CAP = 64 << 10
SELECTOR = "vault-fixture-selection.json"
OVERLAY = "vault-fixture-overlay.json"
SELECTION = "vault-capture-selection.json"
STORAGE_REQUEST = "vault-storage-request.json"
FIXTURE_OUTPUT = "vault-fixture-output.json"
FIXTURE_OUTPUT_FORMAT = "owned-devnet-vault-fixture-output/v2"
RPC_BINDING = "vault-rpc-binding.json"
DEPLOYMENT = "vault-deployment.json"
DEPOSIT = "vault-deposit.json"
BATCH = "vault-batch.json"
WITNESS = "vault-proof.json"
FAILURE = "vault-capture-refusal.json"
COMPARISON = "vault-comparison.json"
FILES = {SELECTOR, OVERLAY, SELECTION, STORAGE_REQUEST, FIXTURE_OUTPUT, RPC_BINDING,
         DEPLOYMENT, DEPOSIT, BATCH, WITNESS, FAILURE, COMPARISON}


def dispatch_selection(contract, raw):
    if raw == "":
        return None
    require(type(raw) is str and contract.sha256 == BASE_CONTRACT_SHA256, "vault_dispatch_contract")
    selected = api_json(raw.encode("utf-8"), 2048)
    exact_keys(selected, {"format", "fixture_account", "l2_chain_id"}, "vault_dispatch_fields")
    require(selected["format"] == "owned-devnet-positive-vault/v1", "vault_dispatch_format")
    address_bytes(selected["fixture_account"])
    require(any(hex_bytes(selected["l2_chain_id"], 32)), "vault_dispatch_l2_chain")
    return selected


def recorded_fixture_selection(report, stdout_pin, selection_pin, dispatch):
    exact_keys(report, {"format", "stdout", "capture_selection", "observation_stdout"},
               "review_vault_fixture_output")
    same(report["format"], FIXTURE_OUTPUT_FORMAT, "review_vault_fixture_output")
    same(report["stdout"], stdout_pin, "review_vault_fixture_output")
    same(report["capture_selection"], selection_pin, "review_vault_fixture_output")
    text = report["observation_stdout"]
    require(type(text) is str and text.isascii(), "review_vault_observation_line")
    observed = text.encode("ascii")
    require(observation_line(observed) == observed, "review_vault_observation_line")
    return capture_selection(observed, dispatch["fixture_account"], dispatch["l2_chain_id"])


def prepare_overlay(source_root, recorder):
    directory = source_root / "flows"
    require(directory.resolve(strict=True) == directory, "vault_overlay_directory")
    amounts = {}
    for name, expected in (("lib.ts", LIB_PIN), ("deposit.ts", DEPOSIT_PIN)):
        file = directory / name
        actual = regular_pin(file, expected[0])
        same(actual, {"bytes": expected[0], "sha256": expected[1]}, "vault_overlay_source_pin")
        amounts[name] = file.read_bytes()
    outputs = observation_sources(amounts["lib.ts"], amounts["deposit.ts"])
    report = {}
    for name, raw in outputs.items():
        file = directory / name
        with file.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        file.chmod(0o400)
        report[name] = regular_pin(file, len(raw))
    same(report, OVERLAY_PINS, "vault_overlay_output_pins")
    recorder.seal(OVERLAY, canonical({"devnet_revision": DEVNET_REVISION,
        "original": {name: dict(zip(("bytes", "sha256"), pin(raw))) for name, raw in amounts.items()},
        "observed": report}))
    return report


def receipt_identity(row, selection, deployment):
    which = "deployment" if deployment else "deposit"
    endpoint = selection[which]
    receipt, data = row["receipt"], row["input"]
    require(uint(row["domainId"], 32) == 1 and row["tag"] in ("latest", "finalized")
            and row["sendHash"] == endpoint["send_hash"] and row["sender"] == endpoint["sender"]
            and receipt["status"] == "SUCCESS" and receipt["contractId"] == selection["contract_id"],
            which + "_receipt_identity")
    require(receipt["codeHash"] == VAULT_INSTRUMENTED_CODE_HASH, which + "_receipt_instrumented_code")
    batch, index = uint(row["batchId"]), uint(row["globalInputIndex"])
    require(uint(receipt["batchId"]) == batch, which + "_receipt_batch")
    require(uint(receipt["inputIndex"]) == index, which + "_receipt_input_index")
    kind, label = (4, "DeployContractFinalize") if deployment else (1, "Deposit")
    source = hex_bytes(endpoint["source_account_block_hash"], 32)
    require(data["kind"] == label and uint(data["inputKind"], 8) == kind
            and data["sourceAccountBlockHash"] == source.hex(), which + "_input_identity")
    if deployment:
        require(data["codeHash"] == VAULT_CODE, "vault_deployment_code")
        tail = bytes.fromhex(VAULT_CODE)
        returned = hex_bytes(row["returnData"], 64)
        require(returned == tail + bytes.fromhex(VAULT_INSTRUMENTED_CODE_HASH)
                and receipt["returnHash"] == H(returned).hex(), "vault_deployment_return_data")
        derived = H(address_bytes(endpoint["sender"]) + index.to_bytes(8, "big")
                    + hex_bytes(selection["l2_chain_id"], 32))
        require(derived.hex() == selection["contract_id"], "vault_deployment_address")
    else:
        asset = bytes(22) + bytes.fromhex(ZNN_TOKEN)
        require(data["targetContract"] == selection["contract_id"] and data["depositAsset"] == asset.hex()
                and data["depositAmount"] == CREDIT, "vault_deposit_fields")
        tail = hex_bytes(selection["contract_id"], 32) + uint(data["plasmaLimit"]).to_bytes(8, "big") \
            + asset + int(CREDIT).to_bytes(32, "big")
    require(receipt["inputHash"] == H(bytes([kind]) + source + tail).hex(), which + "_input_hash")
    return batch, index


def deposit_batch(row, batch_id, index, send):
    require(uint(row["domainId"], 32) == 1 and uint(row["batchId"]) == batch_id, "vault_selected_numeric_batch")
    first, last = uint(row["firstInputSeq"]), uint(row["lastInputSeq"])
    require(first <= index <= last, "vault_deposit_input_range")
    inputs = row["inputs"]
    require(type(inputs) is list and len(inputs) <= 4096, "vault_batch_inputs_bound")
    rows = [item for item in inputs if item["sendHash"] == send]
    require(len(rows) == 1 and uint(rows[0]["globalInputIndex"]) == index and rows[0]["status"] == "SUCCESS",
            "vault_deposit_not_in_batch")
    root = hex_bytes(row["postStateRoot"], 32)
    require(any(root), "vault_batch_zero_root")
    return root, (first, last)


def storage_selection(selection):
    account = address_bytes(selection["deposit"]["sender"])
    token = bytes.fromhex(ZNN_TOKEN)
    contract = hex_bytes(selection["contract_id"], 32)
    local = H(b"\x01" + H(b"L1_CALLER:" + account) + bytes(22) + token)
    return {"contract_id": contract.hex(), "vault_balance": {"account_hex": account.hex(),
             "token_standard_hex": token.hex()}, "profile": PROFILE}, local, H(contract + local)


def checked_value(raw, batch, root, path):
    present, value, proof = gateway_witness(api_json(raw, PROOF_CAP), 1, batch, root, path)
    require(present and type(value) is bytes and len(value) == 32
            and str(int.from_bytes(value, "big")) == CREDIT, "vault_expected_positive_amount")
    membership(root, path, proof, value, PROFILE["max_proof_bytes"], PROFILE["max_value_bytes"], PROFILE["max_siblings"])
    return value, proof


def compare_consumer(report, request, selection, batch_id, root, witness, witness_pin, *, input_range):
    same(request["batch_id"], batch_id, "vault_l1_request_batch")
    entry = report["result"]["entry"]
    same(entry["PostStateRoot"], root.hex(), "vault_accepted_l1_root")
    same((entry["FirstInputSeq"], entry["LastInputSeq"]), input_range, "vault_accepted_l1_input_range")
    selected, local, path = storage_selection(selection)
    value, proof = checked_value(witness, batch_id, root, path)
    expected = {"domain_id": 1, "batch_id": batch_id, "post_state_root": root.hex(),
        "contract_id": selected["contract_id"], "local_key_hex": local.hex(), "path": path.hex(),
        "present": True, "value_hex": value.hex(), "proof_bytes": len(proof), "proof_sha3_256": H(proof).hex(),
        "vault_balance": {**selected["vault_balance"], "interface_sha256": VAULT_INTERFACE, "amount_base_units": CREDIT}}
    same(report.get("l2_storage"), expected, "vault_consumer_result")
    return {"format": "owned-devnet-positive-vault-comparison/v1",
            "scope": report["scope"], "request": request, "storage": expected,
            "proof_result": witness_pin, "production_qualified": False}


@dataclass(frozen=True)
class Captured:
    batch_id: int
    root: bytes
    input_range: tuple[int, int]
    selection: object
    proof: object
    request_pin: object

    @property
    def binary_pins(self):
        return CONSUMER["binaries"]

    @property
    def comparison_file(self):
        return COMPARISON

    def cli_arguments(self):
        directory = self.proof.directory
        with self.proof.open_stdout(PROOF_CAP):
            same(regular_pin(directory / STORAGE_REQUEST, 2048),
                 {key: self.request_pin[key] for key in ("bytes", "sha256")}, "vault_request_file_changed")
        return ["--l2-storage-request", str(directory / STORAGE_REQUEST),
                "--l2-proof-result", str(directory / self.proof.stdout_name)]

    def compare(self, report, request):
        return compare_consumer(report, request, self.selection, self.batch_id, self.root, self.proof.stdout(PROOF_CAP),
                                self.proof.receipt["outputs"]["stdout"], input_range=self.input_range)


class Observe:
    """Capture once from the owned fixture's live stdout, before gateway shutdown."""

    def __init__(self, recorder, rpc, dispatch, binaries, directory, environment, guard, gateway):
        self.recorder, self.rpc, self.dispatch = recorder, rpc, dispatch
        self.binaries, self.directory, self.environment = binaries, directory, environment
        self.guard, self.gateway = guard, gateway
        self.identity = self.capture = None
        self.prefix = bytearray()
        self.request_names = []

    def __call__(self):
        self.guard()
        if self.capture is not None:
            return
        try:
            self.read_observation()
        except (Refused, OSError, KeyError, ValueError, TypeError, AttributeError) as error:
            self.recorder.seal(FAILURE, canonical({
                "format": "owned-devnet-vault-capture-refusal/v1",
                "reason": error.reason if isinstance(error, Refused) else type(error).__name__}))
            raise

    def read_observation(self):
        self.recorder.check()
        path = self.recorder.directory / "fixture-deposit.stdout"
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        with os.fdopen(os.open(path, flags), "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and len(self.prefix) <= info.st_size <= OUTPUT_CAP, "vault_fixture_live_stdout")
            identity = (info.st_dev, info.st_ino)
            require(self.identity is None or self.identity == identity, "vault_fixture_live_stdout_replaced")
            self.identity = identity
            if len(self.prefix) == info.st_size:
                return
            stream.seek(len(self.prefix))
            appended = stream.read(info.st_size - len(self.prefix))
        self.prefix.extend(appended)
        selection = observed_sends(bytes(self.prefix))
        if selection is not None:
            selected = capture_selection(bytes(self.prefix), self.dispatch["fixture_account"], self.dispatch["l2_chain_id"])
            self.capture = self.collect(selected)

    def read(self, name, method, parameters):
        request_name = f"rpc-{self.rpc.calls + 1:02d}.request.json"
        self.request_names.append(request_name)
        return self.rpc._read(method, parameters, 128 << 10, stdout_name=name)

    def collect(self, selection):
        self.recorder.seal(SELECTION, canonical(selection))
        deploy = self.read(DEPLOYMENT, "zeno_getReceipt", [selection["deployment"]["send_hash"]])
        deploy_batch, deploy_index = receipt_identity(deploy, selection, True)
        deposit = self.read(DEPOSIT, "zeno_getReceipt", [selection["deposit"]["send_hash"]])
        batch, index = receipt_identity(deposit, selection, False)
        require(deploy_batch <= batch and deploy_index < index, "vault_deposit_order")
        root, input_range = deposit_batch(self.read(BATCH, "zeno_getBatch", [1, batch]), batch, index,
                                          selection["deposit"]["send_hash"])
        storage, _, path = storage_selection(selection)
        request = self.recorder.seal(STORAGE_REQUEST, canonical(storage))
        same(self.binaries.verify(), CONSUMER["binaries"], "vault_collector_binary_pins")
        candidate = self.recorder.run("collect-vault", [str(self.binaries.directory / "fetch-bundle"),
             "experimental-vault-balance", "--rpc", self.gateway, "--domain-id", "1", "--batch-id", str(batch),
             "--contract-id", storage["contract_id"], "--account-hex", storage["vault_balance"]["account_hex"],
             "--token-standard-hex", ZNN_TOKEN, "--expect-post-state-root", root.hex(), "--timeout", "4s"],
             self.directory, self.environment, stdout_cap=PROOF_CAP, stderr_cap=4096, timeout=6,
             guard=self.guard, stdout_name=WITNESS)
        checked_value(candidate.stdout(PROOF_CAP), batch, root, path)
        self.recorder.seal(RPC_BINDING, canonical({
            "format": "owned-devnet-vault-rpc-binding/v1", "requests": self.request_names,
            "batch_id_decimal": str(batch), "post_state_root": root.hex(),
            "proof_result": candidate.receipt["outputs"]["stdout"]}))
        return Captured(batch, root, input_range, selection, candidate, request)

    def finish(self, result):
        require(self.capture is not None, "vault_observation_unavailable")
        observed = observation_line(result.stdout(OUTPUT_CAP))
        require(observed is not None, "vault_fixture_observation_unavailable")
        selection = capture_selection(observed, self.dispatch["fixture_account"], self.dispatch["l2_chain_id"])
        same(selection, self.capture.selection, "vault_completed_fixture_selection")
        self.recorder.seal(FIXTURE_OUTPUT, canonical({"format": FIXTURE_OUTPUT_FORMAT,
            "stdout": result.receipt["outputs"]["stdout"], "observation_stdout": observed.decode("ascii"),
            "capture_selection": regular_pin(self.recorder.directory / SELECTION, 2048)}))
        return self.capture
