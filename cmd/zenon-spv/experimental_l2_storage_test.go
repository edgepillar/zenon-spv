// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edgepillar/zenon-spv/internal/verify"
)

func TestExperimentalBatchContextCLIL2StorageScope(t *testing.T) {
	f := newBatchContextCLIInputs(t)
	baseline := batchContextCLIReport(t, experimentalContextQueryCommand, f.args(), 0)
	if baseline.Result == nil || baseline.L2Storage != nil {
		t.Fatal("ordinary three-row query changed")
	}

	dir := filepath.Dir(f.requestPath)
	request := filepath.Join(dir, "l2-request.json")
	witness := filepath.Join(dir, "l2-witness.json")
	if err := os.WriteFile(request, experimentalCLIJSON(t, map[string]any{
		"contract_id": strings.Repeat("11", 32), "local_key_hex": "0001",
	}), 0600); err != nil {
		t.Fatal(err)
	}
	withRequest := append(f.args()[:8:8], "--l2-storage-request", request)
	batchContextCLIReport(t, experimentalContextQueryCommand, append(withRequest, f.bundlePath), 64)
	withWitness := append(withRequest[:len(withRequest):len(withRequest)], "--l2-proof-result", witness, f.bundlePath)

	batch := baseline.Result
	wrongBatch := experimentalCLIJSON(t, map[string]any{
		"domainId": batch.Context.Entry.DomainID, "batchId": batch.Request.BatchID + 1,
		"postStateRoot": batch.Entry.PostStateRoot, "verified": true, "proofs": []any{map[string]any{}},
	})
	for _, test := range []struct {
		name, category string
		raw            []byte
		exit           int
	}{
		{"other batch", "identity_mismatch", wrongBatch, 1},
		{"unavailable witness", "unavailable", []byte("null"), 2},
		{"ambiguous witness", "invalid_witness", []byte("{\"batchId\":0,\"batchId\":1}"), 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := os.WriteFile(witness, test.raw, 0600); err != nil {
				t.Fatal(err)
			}
			report := batchContextCLIReport(t, experimentalContextQueryCommand, withWitness, test.exit)
			if report.Error == nil || report.Error.Stage != "l2_storage_witness" || report.Error.Category != test.category ||
				report.Headers == nil || report.Headers.Outcome != "ACCEPT" || report.L2Storage != nil || report.Result != nil {
				t.Fatalf("unexpected scoped refusal: %+v", report)
			}
		})
	}
}

func TestExperimentalL2StorageRequestProfiles(t *testing.T) {
	contract := strings.Repeat("11", 32)
	profile := verify.ExperimentalL2StorageProfile{Version: 1, MaxProofBytes: 8327, MaxValueBytes: 32, MaxSiblings: 256}
	raw := map[string]any{"contract_id": contract, "local_key_hex": "0001"}
	legacy, err := decodeExperimentalL2StorageRequest(experimentalCLIJSON(t, raw))
	if err != nil || legacy.profile != verify.DefaultExperimentalL2StorageProfile() {
		t.Fatal("legacy input lost its original limits", err)
	}
	vault := map[string]any{"contract_id": contract, "profile": profile, "vault_balance": map[string]any{
		"account_hex": "0022222222222222222222222222222222222222", "token_standard_hex": strings.Repeat("33", 10),
	}}
	typed, err := decodeExperimentalL2StorageRequest(experimentalCLIJSON(t, vault))
	if err != nil || typed.profile != profile || typed.selection.Vault == nil || typed.selection.LocalKey != nil {
		t.Fatal("explicit typed profile was not selected", err)
	}
	raw["profile"] = profile
	selected, err := decodeExperimentalL2StorageRequest(experimentalCLIJSON(t, raw))
	if err != nil || selected.profile != profile || len(selected.selection.LocalKey) != 2 {
		t.Fatal("explicit raw profile was not selected", err)
	}
	for _, invalid := range []any{nil, map[string]any{"version": 1},
		verify.ExperimentalL2StorageProfile{Version: 1, MaxProofBytes: 8327, MaxValueBytes: 0, MaxSiblings: 256},
		verify.ExperimentalL2StorageProfile{Version: 2, MaxProofBytes: 8327, MaxValueBytes: 32, MaxSiblings: 256}} {
		raw["profile"] = invalid
		if _, err := decodeExperimentalL2StorageRequest(experimentalCLIJSON(t, raw)); err == nil {
			t.Fatal("invalid profile fell back to the compatibility limits")
		}
	}
	vault["local_key_hex"] = "0001"
	if _, err := decodeExperimentalL2StorageRequest(experimentalCLIJSON(t, vault)); err == nil {
		t.Fatal("mixed raw and typed key selection was accepted")
	}
}
