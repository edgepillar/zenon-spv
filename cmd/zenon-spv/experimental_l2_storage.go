// SPDX-License-Identifier: MIT

package main

import (
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/proof"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

type experimentalL2StorageRequest struct {
	selection verify.ExperimentalL2StorageRequest
	profile   verify.ExperimentalL2StorageProfile
}

func decodeExperimentalL2StorageRequest(raw []byte) (experimentalL2StorageRequest, error) {
	var contract, key string
	profile, ok := decodeExperimentalL2StorageObject(raw, map[string]any{"contract_id": &contract, "local_key_hex": &key})
	if ok {
		contractBytes, err := decodeExperimentalL2Hex(contract, chain.HashSize)
		if err != nil || len(contractBytes) != chain.HashSize {
			return experimentalL2StorageRequest{}, errExperimentalCLIInput
		}
		localKey, err := decodeExperimentalL2Hex(key, verify.MaxExperimentalL2StorageKeyBytes)
		if err != nil {
			return experimentalL2StorageRequest{}, errExperimentalCLIInput
		}
		return experimentalL2StorageRequest{
			selection: verify.ExperimentalL2StorageRequest{ContractID: chain.Hash(contractBytes), LocalKey: localKey},
			profile:   profile,
		}, nil
	}

	var vault json.RawMessage
	var account, token string
	profile, ok = decodeExperimentalL2StorageObject(raw, map[string]any{"contract_id": &contract, "vault_balance": &vault})
	if !ok || decodeExperimentalCLIObject(vault, map[string]any{"account_hex": &account, "token_standard_hex": &token}) != nil {
		return experimentalL2StorageRequest{}, errExperimentalCLIInput
	}
	selection, err := proof.ParseCandidatePhase1VaultSelection(contract, account, token)
	if err != nil {
		return experimentalL2StorageRequest{}, errExperimentalCLIInput
	}
	return experimentalL2StorageRequest{
		selection: verify.ExperimentalL2StorageRequest{Vault: &selection},
		profile:   profile,
	}, nil
}

func decodeExperimentalL2StorageObject(raw []byte, fields map[string]any) (verify.ExperimentalL2StorageProfile, bool) {
	var profile verify.ExperimentalL2StorageProfile
	fields["profile"] = &profile
	if decodeExperimentalCLIObject(raw, fields) == nil {
		return profile, true
	}
	delete(fields, "profile")
	// Match the original exact shape. An invalid explicit profile cannot fall
	// back to the compatibility limits because that field is now unexpected.
	return verify.DefaultExperimentalL2StorageProfile(), decodeExperimentalCLIObject(raw, fields) == nil
}

func decodeExperimentalL2Hex(value string, limit int) ([]byte, error) {
	if len(value) > 2*limit || strings.ContainsAny(value, "ABCDEF") {
		return nil, errExperimentalCLIInput
	}
	return hex.DecodeString(value)
}
