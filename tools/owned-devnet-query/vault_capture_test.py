# SPDX-License-Identifier: GPL-3.0-only

import hashlib
import json
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import sys; sys.path.insert(0, str(Path(__file__).resolve().parent))
import artifacts
import model
from query_checks import address_text
import review
import vault_capture as vault

HERE = Path(__file__).resolve().parent
CONTRACT = model.read_contract(HERE / "reference-gas-renewal-1-contract.json")


def vectors():
    address = bytes.fromhex("00" + "22" * 19)
    account = address_text(address)
    chain = bytes.fromhex("33" * 32)
    code = bytes.fromhex(vault.VAULT_CODE)
    deployed_at = (1 << 53) + 11
    deposited_at = deployed_at + 2
    batch = (1 << 53) + 19
    deploy_tx, deposit_tx = bytes.fromhex("44" * 32), bytes.fromhex("55" * 32)
    contract_id = hashlib.sha3_256(address + struct.pack(">Q", deployed_at) + chain).digest()
    asset = bytes(22) + bytes.fromhex(vault.ZNN_TOKEN)
    dispatch = {"format": "owned-devnet-positive-vault/v1", "fixture_account": account, "l2_chain_id": chain.hex()}
    marker = vault.MARKER + json.dumps({
        "format": "owned-devnet-vault-sends/v1", "sender": account, "deployment_send_hash": deploy_tx.hex(),
        "deposit_send_hash": deposit_tx.hex(), "contract_id": contract_id.hex(), "code_hash": code.hex(),
        "deposit_amount_base_units": vault.CREDIT}).encode("ascii") + b"\n"
    chosen = vault.capture_selection(marker, account, chain.hex())

    def receipt(number, position, tx, kind, code_input, preimage):
        return {"domainId": 1, "batchId": number, "globalInputIndex": position, "tag": "latest",
            "sendHash": tx.hex(), "sender": account, "receipt": {"status": "SUCCESS", "batchId": number, "inputIndex": position,
                "inputHash": hashlib.sha3_256(preimage).hexdigest(), "contractId": contract_id.hex(),
                "codeHash": vault.VAULT_INSTRUMENTED_CODE_HASH},
            "input": {**code_input, "inputKind": kind, "sourceAccountBlockHash": tx.hex()}}

    value = int(vault.CREDIT).to_bytes(32, "big")
    deploy = receipt(batch - 1, deployed_at, deploy_tx, 4, {"kind": "DeployContractFinalize", "codeHash": code.hex()},
                     struct.pack(">B32s32s", 4, deploy_tx, code))
    returned = code + bytes.fromhex(vault.VAULT_INSTRUMENTED_CODE_HASH)
    deploy["returnData"] = returned.hex()
    deploy["receipt"]["returnHash"] = hashlib.sha3_256(returned).hexdigest()
    deposit = receipt(batch, deposited_at, deposit_tx, 1, {"kind": "Deposit", "targetContract": contract_id.hex(),
                     "depositAsset": asset.hex(), "depositAmount": vault.CREDIT, "plasmaLimit": 6500},
                     struct.pack(">B32s32sQ32s32s", 1, deposit_tx, contract_id, 6500, asset, value))
    key = hashlib.sha3_256(b"\x01" + hashlib.sha3_256(b"L1_CALLER:" + address).digest() + asset).digest()
    path = hashlib.sha3_256(contract_id + key).digest()
    leaf = hashlib.sha3_256(path + value).digest()
    root = leaf
    position = int.from_bytes(path, "big")
    for bit in range(256):
        empty = bytes(32)
        root = hashlib.sha3_256(empty + root if position & (1 << bit) else root + empty).digest()
    proof = bytes([1]) + path + leaf + bytes(34) + struct.pack(">I",len(value)) + value
    witness = {"domainId": 1, "batchId": batch, "verified": False, "postStateRoot": root.hex(),
              "proofs": [{"path": path.hex(), "present": True, "value": value.hex(), "proof": proof.hex()}]}
    batch_row = {"domainId": 1, "batchId": batch, "postStateRoot": root.hex(),
                 "firstInputSeq": deposited_at, "lastInputSeq": deposited_at,
                 "inputs": [{"globalInputIndex": deposited_at, "sendHash": deposit_tx.hex(), "status": "SUCCESS"}]}
    storage = {"domain_id": 1, "batch_id": batch, "post_state_root": root.hex(), "contract_id": contract_id.hex(),
               "local_key_hex": key.hex(), "path": path.hex(), "present": True, "value_hex": value.hex(),
               "proof_bytes": len(proof), "proof_sha3_256": hashlib.sha3_256(proof).hexdigest(),
               "vault_balance": {"account_hex": address.hex(), "token_standard_hex": vault.ZNN_TOKEN,
                                 "interface_sha256": vault.VAULT_INTERFACE, "amount_base_units": vault.CREDIT}}
    return dispatch, marker, chosen, deploy, deposit, batch_row, witness, storage


class FixtureVaultTests(unittest.TestCase):
    def setUp(self):
        (self.dispatch, self.marker, self.selection, self.deploy, self.deposit,
         self.batch, witness, self.storage) = vectors()
        self.witness = model.canonical(witness)

    def test_opt_in_and_complete_marker(self):
        self.assertIsNone(vault.dispatch_selection(CONTRACT, ""))
        self.assertEqual(vault.dispatch_selection(CONTRACT, json.dumps(self.dispatch)), self.dispatch)
        with self.assertRaisesRegex(model.Refused, "vault_dispatch_contract"):
            vault.dispatch_selection(model.read_contract(HERE / "contract.json"), json.dumps(self.dispatch))
        self.assertIsNone(vault.observed_sends(self.marker[:-1]))
        with self.assertRaisesRegex(model.Refused, "vault_fixture_duplicate_observation"):
            vault.observed_sends(self.marker * 2)
        with self.assertRaisesRegex(model.Refused, "vault_fixture_source_pin"):
            vault.observation_sources(b"other", b"source")

    def test_receipt_and_batch_identity(self):
        self.assertEqual(vault.receipt_identity(self.deploy, self.selection, True), ((1 << 53) + 18, (1 << 53) + 11))
        batch, index = vault.receipt_identity(self.deposit, self.selection, False)
        self.assertEqual(batch, (1 << 53) + 19)
        root, input_range = vault.deposit_batch(self.batch, batch, index, self.deposit["sendHash"])
        self.assertEqual(root.hex(), self.batch["postStateRoot"])
        self.assertEqual(input_range, (index, index))
        for row, deployment, name in ((self.deploy, True, "deployment"), (self.deposit, False, "deposit")):
            with self.subTest(receipt=name), self.assertRaisesRegex(model.Refused, name + "_receipt_input_index"):
                inconsistent = {**row, "receipt": {**row["receipt"], "inputIndex": row["globalInputIndex"] + 1}}
                vault.receipt_identity(inconsistent, self.selection, deployment)
        for outside in (index - 1, index + 1):
            with self.subTest(outside=outside), self.assertRaisesRegex(model.Refused, "vault_deposit_input_range"):
                wrong_range = {**self.batch, "firstInputSeq": outside, "lastInputSeq": outside}
                vault.deposit_batch(wrong_range, batch, index, self.deposit["sendHash"])
        for field, bad, reason in (("plasmaLimit", 6501, "deposit_input_hash"),
                                   ("depositAmount", "100000001", "vault_deposit_fields"),
                                   ("kind", "CallL2", "deposit_input_identity")):
            with self.subTest(field=field):
                row = {**self.deposit, "input": {**self.deposit["input"], field: bad}}
                with self.assertRaisesRegex(model.Refused, reason):
                    vault.receipt_identity(row, self.selection, False)
        with self.assertRaisesRegex(model.Refused, "vault_deposit_not_in_batch"):
            vault.deposit_batch({**self.batch, "inputs": self.batch["inputs"] * 2}, batch, index, self.deposit["sendHash"])

    def test_receipts_bind_the_instrumented_code_and_deployment_return(self):
        for row, deployment, name in ((self.deploy, True, "deployment"), (self.deposit, False, "deposit")):
            with self.subTest(receipt=name), self.assertRaisesRegex(model.Refused, name + "_receipt_instrumented_code"):
                wrong_module = {**row, "receipt": {**row["receipt"], "codeHash": vault.VAULT_CODE}}
                vault.receipt_identity(wrong_module, self.selection, deployment)
        wrong_input = {**self.deploy, "input": {**self.deploy["input"], "codeHash": vault.VAULT_INSTRUMENTED_CODE_HASH}}
        with self.assertRaisesRegex(model.Refused, "vault_deployment_code"):
            vault.receipt_identity(wrong_input, self.selection, True)
        swapped = bytes.fromhex(vault.VAULT_INSTRUMENTED_CODE_HASH + vault.VAULT_CODE)
        wrong_order = {**self.deploy, "returnData": swapped.hex(),
                       "receipt": {**self.deploy["receipt"], "returnHash": hashlib.sha3_256(swapped).hexdigest()}}
        wrong_hash = {**self.deploy, "receipt": {**self.deploy["receipt"], "returnHash": "00" * 32}}
        for row in (wrong_order, wrong_hash):
            with self.assertRaisesRegex(model.Refused, "vault_deployment_return_data"):
                vault.receipt_identity(row, self.selection, True)

    def test_consumer_comparison_requires_selected_root_range_and_amount(self):
        batch, root = self.batch["batchId"], bytes.fromhex(self.batch["postStateRoot"])
        input_range = (self.batch["firstInputSeq"], self.batch["lastInputSeq"])
        request = {"batch_id": batch}
        entry = {"PostStateRoot": root.hex(), "FirstInputSeq": input_range[0], "LastInputSeq": input_range[1]}
        report = {"scope": "EXPERIMENTAL_CONFIGURED_HEADER_THREE_ROW_MEMBERSHIP",
                  "result": {"entry": entry}, "l2_storage": self.storage}
        witness_pin = {"file": vault.WITNESS, "bytes": len(self.witness), "sha256": hashlib.sha256(self.witness).hexdigest()}

        def compare(actual, selected=request):
            return vault.compare_consumer(actual, selected, self.selection, batch, root, self.witness, witness_pin,
                                          input_range=input_range)

        result = compare(report)
        self.assertEqual(result["storage"]["vault_balance"]["amount_base_units"], vault.CREDIT)
        with self.assertRaisesRegex(model.Refused, "vault_accepted_l1_root"):
            compare({**report, "result": {"entry": {**entry, "PostStateRoot": "00" * 32}}})
        with self.assertRaisesRegex(model.Refused, "vault_accepted_l1_input_range"):
            compare({**report, "result": {"entry": {**entry, "LastInputSeq": input_range[1] + 1}}})
        with self.assertRaisesRegex(model.Refused, "vault_l1_request_batch"):
            compare(report, {"batch_id": 0})
        with self.assertRaisesRegex(model.Refused, "vault_consumer_result"):
            compare({**report, "l2_storage": None})

    def test_consumer_override_retains_oracle_pin(self):
        chosen = (vault.CONSUMER_SOURCE, vault.CONSUMER)
        self.assertEqual(artifacts.component_selection(CONTRACT, "consumer", chosen), chosen)
        self.assertEqual(artifacts.component_selection(CONTRACT, "parent_oracle", chosen),
                         artifacts.component_selection(CONTRACT, "parent_oracle"))
        self.assertNotEqual(artifacts.component_selection(CONTRACT, "consumer"), chosen)

    def test_review_requires_exact_observed_source(self):
        observed = {
            **vault.OVERLAY_PINS,
            "d4-observed-deposit.ts": {**vault.OVERLAY_PINS["d4-observed-deposit.ts"], "sha256": "11" * 32},
        }
        documents = {
            vault.SELECTION: self.selection,
            vault.OVERLAY: {
                "devnet_revision": vault.DEVNET_REVISION,
                "original": {
                    "lib.ts": dict(zip(("bytes", "sha256"), vault.LIB_PIN)),
                    "deposit.ts": dict(zip(("bytes", "sha256"), vault.DEPOSIT_PIN)),
                },
                "observed": observed,
            },
        }
        evidence = SimpleNamespace(
            pins={"evidence/" + vault.SELECTOR: {}},
            bytes=lambda name, limit: model.canonical(self.dispatch),
            json=lambda name, limit: documents[name],
        )
        with self.assertRaisesRegex(model.Refused, "review_vault_overlay_output_pins"):
            review.recorded_vault(evidence, CONTRACT)

    def test_observer_validates_completed_command(self):
        recorded = {}
        recorder = SimpleNamespace(directory=HERE, seal=lambda name, raw: recorded.__setitem__(name, raw))
        live = vault.Observe(recorder, None, self.dispatch, None, None, {}, lambda: None, None)
        captured = SimpleNamespace(selection=self.selection)
        live.capture = captured
        stdout = b"fixture setup complete\n" + self.marker + b"fixture finished\n"
        result = SimpleNamespace(stdout=lambda _: stdout, receipt={"outputs": {"stdout": {"file": "fixture-deposit.stdout"}}})
        pin = {"bytes": 12, "sha256": "22" * 32}
        with patch.object(vault, "regular_pin", return_value=pin):
            self.assertIs(live.finish(result), captured)
        report = json.loads(recorded[vault.FIXTURE_OUTPUT])
        self.assertEqual(report["capture_selection"], pin)
        self.assertEqual(report["observation_stdout"].encode("ascii"), self.marker)
        with self.assertRaisesRegex(model.Refused, "vault_fixture_duplicate_observation"):
            live.finish(SimpleNamespace(stdout=lambda _: self.marker * 2))

    def test_offline_fixture_selection_reads_completed_observation(self):
        stdout = {"file": "fixture-deposit.stdout", "bytes": len(self.marker),
                  "sha256": hashlib.sha256(self.marker).hexdigest()}
        raw = model.canonical(self.selection)
        selection_pin = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        report = {"format": vault.FIXTURE_OUTPUT_FORMAT, "stdout": stdout,
                  "capture_selection": selection_pin, "observation_stdout": self.marker.decode("ascii")}
        self.assertEqual(vault.recorded_fixture_selection(report, stdout, selection_pin, self.dispatch), self.selection)
        for field, value, reason in (
                ("observation_stdout", report["observation_stdout"][:-1], "review_vault_observation_line"),
                ("observation_stdout", "fixture setup complete\n" + report["observation_stdout"], "review_vault_observation_line"),
                ("stdout", {**stdout, "bytes": 1}, "review_vault_fixture_output"),
                ("format", "owned-devnet-vault-fixture-output/v1", "review_vault_fixture_output")):
            with self.subTest(field=field), self.assertRaisesRegex(model.Refused, reason):
                vault.recorded_fixture_selection({**report, field: value}, stdout, selection_pin, self.dispatch)
