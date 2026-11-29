// SPDX-License-Identifier: MIT

package verify

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/proof"
)

func l2StorageBytes(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func l2StorageFixture(t *testing.T, root string) ExperimentalBatchContextResult {
	t.Helper()
	var batch ExperimentalBatchContextResult
	batch.Entry.ProtocolVersion = 1
	batch.Context.Entry.DomainID = 1
	batch.Request.BatchID = 9
	batch.Entry.PostStateRoot = chain.Hash(l2StorageBytes(t, root))
	return batch
}

func TestExperimentalL2StorageProfileBounds(t *testing.T) {
	// The path, leaf and one-sibling root are independent SHA3-256 byte
	// oracles. The exact 137-byte envelope fits the tested profile.
	const (
		path = "60b8073d7cee456c7eb5e738b72fc6c84227560337ee22a52ff7136bd6588789"
		leaf = "2e61840b8ecce079f82152d9e87280b779ca6f76b9e8dc5f87c3be1fcb51b062"
		root = "c9b154194f204283888266e88a10b36138f0115a29df11f2e6b0047ab4b9982a"
	)
	request := ExperimentalL2StorageRequest{ContractID: chain.Hash(l2StorageBytes(t, strings.Repeat("11", 32))),
		LocalKey: []byte{0, 1}}
	batch := l2StorageFixture(t, root)
	raw := "01" + path + leaf + "80" + strings.Repeat("00", 31) + "0001" +
		strings.Repeat("31", 32) + "0000000200ff"
	witness := proof.CandidateZenoStorageWitness{
		CandidateZenoStorageSelection: proof.CandidateZenoStorageSelection{DomainID: 1, BatchID: 9, Path: chain.Hash(l2StorageBytes(t, path))},
		Root:                          batch.Entry.PostStateRoot, Present: true, Value: []byte{0, 255}, Proof: l2StorageBytes(t, raw),
	}
	for _, test := range []struct {
		name                   string
		proof, value, siblings int
		accepted               bool
	}{
		{"inclusive caps", 137, 2, 1, true},
		{"proof byte cap", 136, 2, 1, false},
		{"value byte cap", 137, 1, 1, false},
		{"zero sibling cap", 137, 2, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			profile := ExperimentalL2StorageProfile{Version: 1, MaxProofBytes: test.proof, MaxValueBytes: test.value, MaxSiblings: test.siblings}
			query, err := prepareExperimentalL2Storage(batch, request, profile)
			if err != nil {
				t.Fatal(err)
			}
			result, err := query.VerifyWitness(witness)
			if !test.accepted {
				if !errors.Is(err, ErrExperimentalL2StorageWitness) || result != (ExperimentalL2StorageResult{}) {
					t.Fatalf("profile cap yielded a storage result: %+v %v", result, err)
				}
				return
			}
			if err != nil || result.DomainID != 1 || result.BatchID != 9 || result.Path != witness.Path ||
				result.PostStateRoot != witness.Root || !result.Present || result.ValueHex == nil ||
				*result.ValueHex != "00ff" || result.ProofBytes != 137 ||
				hex.EncodeToString(result.ProofSHA3[:]) != "533371844dceab37c30a2c66f6a0cf900aa338325ec53f8060274980721db83c" {
				t.Fatalf("wrong bound match: %+v %v", result, err)
			}
			other := witness
			other.Root[0] ^= 1
			if _, err := query.VerifyWitness(other); !errors.Is(err, ErrExperimentalL2StorageIdentity) {
				t.Fatalf("contradictory root accepted: %v", err)
			}
			other = witness
			other.Value = []byte{1, 2}
			if _, err := query.VerifyWitness(other); !errors.Is(err, ErrExperimentalL2StorageWitness) {
				t.Fatalf("contradictory value accepted: %v", err)
			}
		})
	}
	batch.DomainRecord.RuntimeKind = 1
	if _, err := prepareExperimentalL2Storage(batch, request, DefaultExperimentalL2StorageProfile()); !errors.Is(err, ErrExperimentalL2StorageProfile) {
		t.Fatal("unsupported runtime was not refused", err)
	}
}

func TestExperimentalL2StorageVaultWidthsAndAbsence(t *testing.T) {
	const (
		account = "0022222222222222222222222222222222222222"
		token   = "33333333333333333333"
		key     = "d5336f60c93b175569f081df8a14ea4a56c1e306dd210b52925d36d9495c39af"
		path    = "5f65b0976c2db72c539d9099680b4e49eed4dc707c7ea3fc3a5eab0061932cfd"
		amount  = "57896044618658097711785492504343953926634992332820282019728792003957552474289"
	)
	vault, err := proof.ParseCandidatePhase1VaultSelection(strings.Repeat("11", 32), account, token)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, root, leaf, stored, length, amount string
		present                                  bool
	}{
		{"present u256", "bec08d54ebde2f6303cbc032bba2bd9546038359371417ee099225d07b52a7e3",
			"0bbb1a4a65594705392ba47835af8df36a39d256f2d2549fab36914e0f784fec",
			"800000000000000000000000000000000000000000000000000000003ade68b1", "00000020", amount, true},
		{"proven absence", strings.Repeat("00", 32), strings.Repeat("00", 32), "", "", "0", false},
		{"present empty", "0def5c8644bb89ed3c405629403110bd9feca6c92548652c6c13b70854525d2f",
			"cec8f4681d62c4796a9f12e7901193c89e8008517a6385bb15e4983eec35e3f8", "", "00000000", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			batch := l2StorageFixture(t, c.root)
			query, err := prepareExperimentalL2Storage(batch, ExperimentalL2StorageRequest{Vault: &vault},
				ExperimentalL2StorageProfile{Version: 1, MaxProofBytes: 135, MaxValueBytes: 32})
			if err != nil {
				t.Fatal(err)
			}
			presence := "00"
			if c.present {
				presence = "01"
			}
			witness := proof.CandidateZenoStorageWitness{
				CandidateZenoStorageSelection: proof.CandidateZenoStorageSelection{DomainID: 1, BatchID: 9, Path: chain.Hash(l2StorageBytes(t, path))},
				Root:                          batch.Entry.PostStateRoot, Present: c.present, Value: l2StorageBytes(t, c.stored),
				Proof: l2StorageBytes(t, presence+path+c.leaf+strings.Repeat("00", 34)+c.length+c.stored),
			}
			observed, err := query.VerifyWitness(witness)
			if c.name == "present empty" {
				if !errors.Is(err, ErrExperimentalVaultValue) || observed != (ExperimentalL2StorageResult{}) {
					t.Fatal("invalid vault value published a result", err)
				}
				return
			}
			if err != nil || observed.LocalKeyHex != key || observed.Present != c.present || observed.VaultBalance == nil ||
				observed.VaultBalance.AccountHex != account || observed.VaultBalance.TokenStandardHex != token ||
				observed.VaultBalance.AmountBaseUnits != c.amount ||
				observed.VaultBalance.InterfaceSHA256 != "26f4d8c1b1d1cbf9dcf2ed4d99fcbc4b8e81af5bfb476c756bfd99b759fefba9" ||
				c.present != (observed.ValueHex != nil) || c.present && *observed.ValueHex != c.stored {
				t.Fatalf("unexpected typed vault balance: %+v %v", observed, err)
			}
		})
	}
}

func TestExperimentalBatchContextL2StorageOwnsSelection(t *testing.T) {
	fixture := newBatchContextFixture(t)
	localKey := []byte{0, 1}
	request := ExperimentalL2StorageRequest{ContractID: chain.Hash(l2StorageBytes(t, strings.Repeat("11", 32))), LocalKey: localKey}
	profile := DefaultExperimentalL2StorageProfile()
	batch, query, err := fixture.query.QueryWitnessesForL2Storage(fixture.Request, fixture.witness, request, profile)
	if err != nil {
		t.Fatal(err)
	}
	selected, root, ok := query.Selection()
	if !ok || selected.BatchID != fixture.Request.BatchID || selected.DomainID != batch.Context.Entry.DomainID ||
		root != batch.Entry.PostStateRoot || hex.EncodeToString(selected.Path[:]) != "60b8073d7cee456c7eb5e738b72fc6c84227560337ee22a52ff7136bd6588789" {
		t.Fatal("L2 selection lost the accepted batch or local key")
	}
	batch.Entry.PostStateRoot[0] ^= 1
	localKey[1] ^= 1
	after, rootAfter, _ := query.Selection()
	if after != selected || rootAfter != root {
		t.Fatal("detached input or report mutated the L2 selection")
	}
	fixture.witness.BatchEntry.Root[0] ^= 1
	_, refused, err := fixture.query.QueryWitnessesForL2Storage(fixture.Request, fixture.witness, request, profile)
	if !errors.Is(err, ErrExperimentalBatchEntryWitnessRoot) {
		t.Fatal("wrong L1 root created a query", err)
	}
	if _, _, ok := refused.Selection(); ok {
		t.Fatal("refused L1 query produced a storage selection")
	}
	if _, err := refused.VerifyWitness(proof.CandidateZenoStorageWitness{}); !errors.Is(err, ErrUninitializedState) {
		t.Fatal("zero L2 query accepted a witness", err)
	}
}

func TestExperimentalL2StorageRawPresentEmpty(t *testing.T) {
	const (
		path = "60b8073d7cee456c7eb5e738b72fc6c84227560337ee22a52ff7136bd6588789"
		root = "f85f33e905b611c6b9fbbda5655e15cc6fab21ee7084971ae41a95125ce5fc63"
		leaf = "9926da7f6d0df352833278e87a3592e49e97b90b64085710cd603bcd2ef7b7fe"
	)
	batch := l2StorageFixture(t, root)
	query, err := prepareExperimentalL2Storage(batch, ExperimentalL2StorageRequest{
		ContractID: chain.Hash(l2StorageBytes(t, strings.Repeat("11", 32))), LocalKey: []byte{0, 1},
	}, DefaultExperimentalL2StorageProfile())
	if err != nil {
		t.Fatal(err)
	}
	result, err := query.VerifyWitness(proof.CandidateZenoStorageWitness{
		CandidateZenoStorageSelection: proof.CandidateZenoStorageSelection{DomainID: 1, BatchID: 9, Path: chain.Hash(l2StorageBytes(t, path))},
		Root:                          batch.Entry.PostStateRoot, Present: true, Proof: l2StorageBytes(t, "01"+path+leaf+strings.Repeat("00", 38)),
	})
	if err != nil || !result.Present || result.ValueHex == nil || *result.ValueHex != "" || result.VaultBalance != nil {
		t.Fatalf("raw present-empty distinction lost: %+v %v", result, err)
	}
}
