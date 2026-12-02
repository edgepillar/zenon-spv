// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edgepillar/zenon-spv"
)

func archiveFixture(t *testing.T) ([]byte, []byte, selection) {
	t.Helper()
	const fixtures = "../verify-bundle/testdata/"
	profileBytes, err := os.ReadFile(fixtures + "profile.json")
	if err != nil {
		t.Fatal(err)
	}
	selectionBytes, err := os.ReadFile("testdata/selection.json")
	if err != nil {
		t.Fatal(err)
	}
	var selected selection
	if err := json.Unmarshal(selectionBytes, &selected); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(fixtures + "headers.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw, profileBytes, selected
}

func TestArchiveRejectsInvalidInputs(t *testing.T) {
	data, profile, selected := archiveFixture(t)
	for _, tc := range []struct {
		name   string
		change func([]byte, *selection) []byte
	}{
		{"truncated", func(raw []byte, _ *selection) []byte { return raw[:len(raw)-1] }},
		{"trailing object", func(raw []byte, _ *selection) []byte { return append(raw, []byte("{}")...) }},
		{"wrong digest", func(raw []byte, s *selection) []byte { s.ArchiveSHA256 = strings.Repeat("1", 64); return raw }},
		{"wrong tip", func(raw []byte, s *selection) []byte { s.Tip.Hash = strings.Repeat("1", 64); return raw }},
		{"wrong context", func(raw []byte, s *selection) []byte { s.Context = strings.Repeat("1", 64); return raw }},
		{"too few headers", func(raw []byte, s *selection) []byte { s.Tip.Height++; return raw }},
		{"large token", func(raw []byte, s *selection) []byte {
			data := append([]byte(strings.Repeat(" ", 4*maxInputStep)), raw...)
			s.ArchiveBytes = int64(len(data))
			digest := sha256.Sum256(data)
			s.ArchiveSHA256 = hex.EncodeToString(digest[:])
			return data
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := selected
			state, err := readArchive(bytes.NewReader(tc.change(bytes.Clone(data), &s)), s, profile, batchSize)
			if _, _, ok := state.Tip(); err == nil || ok {
				t.Fatalf("wanted a refusal with no published tip: %v", err)
			}
		})
	}
}

func TestArchiveBatchesAcrossActivation(t *testing.T) {
	data, profile, selected := archiveFixture(t)
	// The first eight headers are v1. The next batch begins at v2.
	const headersPerBatch = 8
	state, err := readArchive(bytes.NewReader(data), selected, profile, headersPerBatch)
	if err != nil {
		t.Fatal(err)
	}
	height, hash, ok := state.Tip()
	if !ok || height != selected.Tip.Height || hex.EncodeToString(hash[:]) != selected.Tip.Hash {
		t.Fatalf("unexpected verified tip: %d/%x", height, hash)
	}
	proof, err := os.ReadFile("../verify-bundle/testdata/proofs.json")
	if err != nil {
		t.Fatal(err)
	}
	result, err := state.VerifyCommitment(proof, 0)
	if err != nil || result.Outcome != spv.OutcomeAccept || !result.HasTarget ||
		result.TargetHeight != 3 || result.MomentumHeight != 5011 {
		t.Fatalf("unexpected inclusion after batched verification: %+v %v", result, err)
	}
	// A late archive-level refusal must discard even the fully verified batches.
	selected.ArchiveSHA256 = strings.Repeat("1", 64)
	refused, err := readArchive(bytes.NewReader(data), selected, profile, headersPerBatch)
	if _, _, hasTip := refused.Tip(); err == nil || !strings.Contains(err.Error(), "SHA-256 differs") || hasTip {
		t.Fatalf("wanted a digest refusal with no partial state: %v", err)
	}
}

func TestArchiveWritesCheckpointOnlyAfterValidation(t *testing.T) {
	data, profile, selected := archiveFixture(t)
	dir := t.TempDir()
	paths := []string{
		filepath.Join(dir, "selection.json"),
		filepath.Join(dir, "profile.json"),
		filepath.Join(dir, "bundle.json"),
		filepath.Join(dir, "checkpoint.json"),
	}
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(paths[1], profile)
	write(paths[2], data)
	bad := selected
	bad.ArchiveSHA256 = strings.Repeat("1", 64)
	raw, err := json.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	write(paths[0], raw)
	if err := run(paths); err == nil {
		t.Fatal("archive with the wrong digest succeeded")
	}
	if _, err := os.Stat(paths[3]); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("refused archive left a checkpoint: %v", err)
	}
	raw, err = json.Marshal(selected)
	if err != nil {
		t.Fatal(err)
	}
	write(paths[0], raw)
	if err := run(paths); err != nil {
		t.Fatal(err)
	}
	anchorHash, err := decodeHash(selected.Anchor.Hash)
	if err != nil {
		t.Fatal(err)
	}
	context, err := decodeHash(selected.Context)
	if err != nil {
		t.Fatal(err)
	}
	state, err := spv.LoadTrustedState(paths[3],
		spv.GenesisTrustRoot{ChainID: selected.ChainID, Height: selected.Anchor.Height, HeaderHash: anchorHash},
		spv.VerifyOptions{Policy: spv.Policy{W: 6, RetainHeaders: 32}, ProtocolProfileJSON: profile, ExpectedContext: &context})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := os.ReadFile("../verify-bundle/testdata/proofs.json")
	if err != nil {
		t.Fatal(err)
	}
	result, err := state.VerifyCommitment(proof, 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != spv.OutcomeAccept || !result.HasTarget ||
		result.TargetHeight != 3 || result.MomentumHeight != 5011 ||
		hex.EncodeToString(result.TargetAddress[:]) != "004f57405c0cc25ae5d2feef6a26e4e0ae26d535" ||
		hex.EncodeToString(result.TargetHash[:]) != "b00b23462221ce7442d7c7191465cbe23910b3b77d0a6a309263cc3f0fd6b970" ||
		hex.EncodeToString(result.MomentumHash[:]) != "9fc77fb1627188e9953df2a34845cdada8cd13f11ef22c448c3abb0cded76b8f" {
		t.Fatalf("unexpected inclusion after reopening checkpoint: %+v", result)
	}
	before, err := os.ReadFile(paths[3])
	if err != nil {
		t.Fatal(err)
	}
	if err := run(paths); err == nil {
		t.Fatal("archive overwrote an existing checkpoint")
	}
	after, err := os.ReadFile(paths[3])
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("existing checkpoint changed: %v", err)
	}
}
