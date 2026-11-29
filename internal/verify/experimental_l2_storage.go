// SPDX-License-Identifier: MIT

package verify

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"math/big"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/proof"
)

const MaxExperimentalL2StorageKeyBytes = 32

var (
	ErrExperimentalL2StorageProfile  = errors.New("unsupported L2 storage profile")
	ErrExperimentalL2StorageRequest  = errors.New("invalid L2 storage request")
	ErrExperimentalL2StorageIdentity = errors.New("mismatched L2 storage witness identity")
	ErrExperimentalL2StorageWitness  = errors.New("invalid L2 storage witness")
	ErrExperimentalVaultValue        = errors.New("invalid vault balance value")
)

// ExperimentalL2StorageProfile is the local Phase 1 single-proof policy.
// Version 1 counts encoded siblings. Zero permits a proof with no siblings.
type ExperimentalL2StorageProfile struct {
	Version       uint32 `json:"version"`
	MaxProofBytes int    `json:"max_proof_bytes"`
	MaxValueBytes int    `json:"max_value_bytes"`
	MaxSiblings   int    `json:"max_siblings"`
}

// DefaultExperimentalL2StorageProfile preserves the legacy CLI limits when a
// storage request predates explicit profiles. Callers can select lower caps.
func DefaultExperimentalL2StorageProfile() ExperimentalL2StorageProfile {
	return ExperimentalL2StorageProfile{Version: 1, MaxProofBytes: proof.CandidateSMTMaxProofBytes,
		MaxValueBytes: proof.CandidateSMTMaxValueBytes, MaxSiblings: 256}
}

func (p ExperimentalL2StorageProfile) ProofLimits() proof.CandidateSMTLimits {
	return proof.CandidateSMTLimits{MaxProofBytes: p.MaxProofBytes, MaxValueBytes: p.MaxValueBytes}
}

func (p ExperimentalL2StorageProfile) valid() bool {
	return p.Version == 1 && p.ProofLimits().Valid() && p.MaxSiblings >= 0 && p.MaxSiblings <= 256
}

func (p *ExperimentalL2StorageProfile) UnmarshalJSON(raw []byte) error {
	var next ExperimentalL2StorageProfile
	if p == nil || len(raw) > 512 || decodeRequiredObject(raw, map[string]any{
		"version": &next.Version, "max_proof_bytes": &next.MaxProofBytes,
		"max_value_bytes": &next.MaxValueBytes, "max_siblings": &next.MaxSiblings,
	}) != nil || !next.valid() {
		return ErrExperimentalL2StorageProfile
	}
	*p = next
	return nil
}

// ExperimentalL2StorageRequest selects a raw contract key or a typed vault
// balance. For the typed form set Vault alone. Its local key is derived here.
type ExperimentalL2StorageRequest struct {
	ContractID chain.Hash
	LocalKey   []byte
	Vault      *proof.CandidatePhase1VaultSelection
}

type ExperimentalL2StorageResult struct {
	DomainID      uint32                    `json:"domain_id"`
	BatchID       uint64                    `json:"batch_id"`
	PostStateRoot chain.Hash                `json:"post_state_root"`
	ContractID    chain.Hash                `json:"contract_id"`
	LocalKeyHex   string                    `json:"local_key_hex"`
	Path          chain.Hash                `json:"path"`
	Present       bool                      `json:"present"`
	ValueHex      *string                   `json:"value_hex"`
	ProofBytes    int                       `json:"proof_bytes"`
	ProofSHA3     chain.Hash                `json:"proof_sha3_256"`
	VaultBalance  *ExperimentalVaultBalance `json:"vault_balance,omitempty"`
}

type ExperimentalVaultBalance struct {
	AccountHex       string `json:"account_hex"`
	TokenStandardHex string `json:"token_standard_hex"`
	InterfaceSHA256  string `json:"interface_sha256"`
	AmountBaseUnits  string `json:"amount_base_units"`
}

// ExperimentalL2StorageQuery captures the post-state root and selectors from
// one accepted three-row query. Detached reports cannot construct this handle.
type ExperimentalL2StorageQuery struct {
	data *experimentalL2StorageData
}

type experimentalL2StorageData struct {
	selection proof.CandidateZenoStorageSelection
	root      chain.Hash
	contract  chain.Hash
	localKey  []byte
	vault     *proof.CandidatePhase1VaultSelection
	profile   ExperimentalL2StorageProfile
}

// QueryWitnessesForL2Storage verifies the three L1 rows before preparing a
// one-path L2 read. Caller-selected profile and key are detached from inputs.
func (q ExperimentalBatchContextQuery) QueryWitnessesForL2Storage(request ExperimentalBatchContextRequest,
	witnesses ExperimentalBatchContextWitnesses, selected ExperimentalL2StorageRequest,
	profile ExperimentalL2StorageProfile) (ExperimentalBatchContextResult, ExperimentalL2StorageQuery, error) {
	batch, err := q.QueryWitnesses(request, witnesses)
	if err != nil {
		return ExperimentalBatchContextResult{}, ExperimentalL2StorageQuery{}, err
	}
	storage, err := prepareExperimentalL2Storage(batch, selected, profile)
	if err != nil {
		return ExperimentalBatchContextResult{}, ExperimentalL2StorageQuery{}, err
	}
	return batch, storage, nil
}

func prepareExperimentalL2Storage(batch ExperimentalBatchContextResult, request ExperimentalL2StorageRequest, profile ExperimentalL2StorageProfile) (ExperimentalL2StorageQuery, error) {
	if !profile.valid() || batch.Entry.ProtocolVersion != 1 || batch.DomainRecord.RuntimeKind != 0 || batch.DomainRecord.ExecProfile != 0 {
		return ExperimentalL2StorageQuery{}, ErrExperimentalL2StorageProfile
	}
	if len(request.LocalKey) > MaxExperimentalL2StorageKeyBytes {
		return ExperimentalL2StorageQuery{}, ErrExperimentalL2StorageRequest
	}
	data := experimentalL2StorageData{root: batch.Entry.PostStateRoot, contract: request.ContractID,
		localKey: bytes.Clone(request.LocalKey), profile: profile}
	if request.Vault != nil {
		vault := *request.Vault
		if request.LocalKey != nil || !request.ContractID.IsZero() || vault.ContractID.IsZero() {
			return ExperimentalL2StorageQuery{}, ErrExperimentalL2StorageRequest
		}
		key := vault.LocalKey()
		data.contract, data.localKey, data.vault = vault.ContractID, key[:], &vault
	}
	data.selection = proof.CandidateZenoStorageSelection{DomainID: batch.Context.Entry.DomainID, BatchID: batch.Request.BatchID,
		Path: proof.CandidatePhase1StoragePath(data.contract, data.localKey)}
	return ExperimentalL2StorageQuery{data: &data}, nil
}

// Selection returns detached expectations for a bounded evidence adapter.
func (q ExperimentalL2StorageQuery) Selection() (proof.CandidateZenoStorageSelection, chain.Hash, bool) {
	if q.data == nil {
		return proof.CandidateZenoStorageSelection{}, chain.Hash{}, false
	}
	return q.data.selection, q.data.root, true
}

// VerifyWitness checks the candidate against the accepted batch root and the
// locally derived path. The envelope identity and the proven value must agree.
func (q ExperimentalL2StorageQuery) VerifyWitness(witness proof.CandidateZenoStorageWitness) (ExperimentalL2StorageResult, error) {
	if q.data == nil {
		return ExperimentalL2StorageResult{}, ErrUninitializedState
	}
	data := q.data
	if witness.CandidateZenoStorageSelection != data.selection || witness.Root != data.root {
		return ExperimentalL2StorageResult{}, ErrExperimentalL2StorageIdentity
	}
	p := data.profile
	if len(witness.Value) > p.MaxValueBytes {
		return ExperimentalL2StorageResult{}, ErrExperimentalL2StorageWitness
	}
	matches, err := proof.ReadCandidateSMTProofSet(data.root, []proof.CandidateSMTProofInput{
		{Path: data.selection.Path, Proof: witness.Proof, Limits: p.ProofLimits(), MaxSiblings: p.MaxSiblings},
	}, proof.CandidateSMTSetLimits{MaxProofs: 1, MaxTotalProofBytes: p.MaxProofBytes,
		MaxTotalValueBytes: p.MaxValueBytes, MaxTotalSiblings: p.MaxSiblings})
	if err != nil || !matches[0].Canonical || matches[0].Present != witness.Present || !bytes.Equal(matches[0].Value, witness.Value) {
		return ExperimentalL2StorageResult{}, ErrExperimentalL2StorageWitness
	}

	match := matches[0]
	result := ExperimentalL2StorageResult{DomainID: data.selection.DomainID, BatchID: data.selection.BatchID,
		PostStateRoot: data.root, ContractID: data.contract, LocalKeyHex: hex.EncodeToString(data.localKey),
		Path: data.selection.Path, Present: match.Present, ProofBytes: len(witness.Proof), ProofSHA3: chain.Hash(sha3.Sum256(witness.Proof))}
	if match.Present {
		value := hex.EncodeToString(match.Value)
		result.ValueHex = &value
	}
	if vault := data.vault; vault != nil {
		amount := "0" // The pinned balances map defines a proven absent leaf as zero.
		if match.Present {
			if len(match.Value) != 32 {
				return ExperimentalL2StorageResult{}, ErrExperimentalVaultValue
			}
			amount = new(big.Int).SetBytes(match.Value).String()
		}
		result.VaultBalance = &ExperimentalVaultBalance{
			AccountHex: hex.EncodeToString(vault.Account[:]), TokenStandardHex: hex.EncodeToString(vault.TokenStandard[:]),
			InterfaceSHA256: proof.CandidatePhase1VaultInterfaceSHA256, AmountBaseUnits: amount,
		}
	}
	return result, nil
}
