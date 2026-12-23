package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/edgepillar/zenon-spv"
	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/proof"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

type proofQueryCorpus struct {
	Source struct{ Commit string }
	Chain  struct {
		Anchor  verify.GenesisTrustRoot
		Vectors []struct {
			Header   chain.Header
			Momentum json.RawMessage
			Content  []chain.AccountHeader
		}
	}
	Segments []struct {
		Address    chain.Address
		RPCAddress string `json:"rpc_address"`
		Vectors    []struct {
			Block chain.AccountBlock
			RPC   json.RawMessage
		}
	}
}

func loadProofQueryCorpus(t *testing.T) proofQueryCorpus {
	t.Helper()
	raw, err := os.ReadFile("../../internal/testdata/conformance/contract-batches.json")
	if err != nil {
		t.Fatal(err)
	}
	var c proofQueryCorpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if c.Source.Commit != "3a4131e63881058b6ce2ee81d3a41d0033fafc99" || len(c.Chain.Vectors) != 9 || len(c.Segments) != 1 || len(c.Segments[0].Vectors) != 5 {
		t.Fatal("unexpected pinned node corpus")
	}
	return c
}

func (c proofQueryCorpus) retainedState(t *testing.T) verify.VerifiedState {
	t.Helper()
	opts := verify.VerifyOptions{Policy: verify.DefaultPolicy()}
	state, err := verify.NewVerifiedState(c.Chain.Anchor, opts)
	if err != nil {
		t.Fatal(err)
	}
	var headers []chain.Header
	for _, v := range c.Chain.Vectors {
		headers = append(headers, v.Header)
	}
	result, state := state.Extend(headers)
	if result.Outcome != verify.OutcomeAccept {
		t.Fatal(result)
	}
	path := filepath.Join(t.TempDir(), "trusted-state.json")
	if err := state.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := verify.LoadTrustedState(path, c.Chain.Anchor, opts)
	if err != nil {
		t.Fatal(err)
	}
	return loaded
}

func (c proofQueryCorpus) peer(t *testing.T, differentContent bool) (string, *atomic.Int64) {
	t.Helper()
	momentums := make(map[uint64]json.RawMessage)
	for _, v := range c.Chain.Vectors {
		raw := v.Momentum
		if differentContent && len(v.Content) != 0 {
			// A self-consistent RPC hash is still not the retained header's
			// content commitment. The collector must not call this verified.
			content := slices.Clone(v.Content)
			content[len(content)-1].Hash[0] ^= 1
			header := v.Header
			header.ContentHash = chain.MomentumContentHash(content)
			var wire map[string]any
			if err := json.Unmarshal(raw, &wire); err != nil {
				t.Fatal(err)
			}
			wire["content"].([]any)[len(content)-1].(map[string]any)["hash"] = content[len(content)-1].Hash
			wire["hash"] = header.ComputeHash()
			var err error
			raw, err = json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
		}
		momentums[v.Header.Height] = raw
	}
	calls := &atomic.Int64{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req struct {
			ID     json.RawMessage
			Method string
			Params []json.RawMessage
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var result any
		switch req.Method {
		case "ledger.getFrontierMomentum":
			result = momentums[4009]
		case "ledger.getMomentumsByHeight":
			var start, count uint64
			if len(req.Params) != 2 || json.Unmarshal(req.Params[0], &start) != nil || json.Unmarshal(req.Params[1], &count) != nil ||
				(start != 4001 || count != 9) && (count != 1 || momentums[start] == nil) {
				t.Error("unexpected momentum query")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			list := make([]json.RawMessage, count)
			for i := range list {
				list[i] = momentums[start+uint64(i)]
			}
			result = map[string]any{"list": list}
		case "ledger.getAccountBlocksByHeight":
			want, _ := json.Marshal([]any{c.Segments[0].RPCAddress, 1, 5})
			got, _ := json.Marshal(req.Params)
			if !bytes.Equal(got, want) {
				t.Error("unexpected account query")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var list []json.RawMessage
			for _, v := range c.Segments[0].Vectors {
				list = append(list, v.RPC)
			}
			result = map[string]any{"list": list}
		default:
			t.Error("unexpected RPC method")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL, calls
}

func TestProofOnlyBundleFeedsRetainedQueries(t *testing.T) {
	t.Setenv("ZENON_SPV_RPC", "")
	t.Setenv("ZENON_SPV_PEERS", "")
	c := loadProofQueryCorpus(t)
	state := c.retainedState(t)
	for _, mode := range []string{"commitments", "segments", "multi pinned", "multi frontier", "default headers", "explicit false"} {
		t.Run(mode, func(t *testing.T) {
			a, aCalls := c.peer(t, false)
			b, bCalls := c.peer(t, false)
			path := filepath.Join(t.TempDir(), "bundle.json")
			args := []string{"--rpc", a, "--height", "4009", "--count", "8", "--out", path}
			proofOnly := mode != "default headers" && mode != "explicit false"
			if proofOnly {
				args = append(args, "--proof-only")
			} else {
				args = append(args, "--checkpoint", filepath.Join(t.TempDir(), "observed-checkpoint.json"))
			}
			if mode == "explicit false" {
				args = append(args, "--proof-only=false")
			}
			if mode == "commitments" {
				args = append(args, "--commitments", c.Segments[0].RPCAddress)
			} else {
				args = append(args, "--segments", c.Segments[0].RPCAddress+":1-5")
			}
			multi := strings.HasPrefix(mode, "multi")
			if multi {
				args = append(args, "--peers", a+","+b, "--quorum", "2")
			}
			if mode == "multi frontier" {
				args = append(args, "--height", "-1", "--safety-margin", "0")
			}
			if err := run(args); err != nil {
				t.Fatal(err)
			}
			bundle, err := proof.LoadHeaderBundle(path)
			if err != nil {
				t.Fatal(err)
			}
			wantHeaders := 8
			if proofOnly {
				wantHeaders = 0
			}
			if len(bundle.Headers) != wantHeaders || len(bundle.Commitments) != 5 || bundle.ChainID != c.Chain.Anchor.ChainID || bundle.ClaimedGenesis != c.Chain.Vectors[0].Header.HeaderHash {
				t.Fatal("wrong candidate envelope or dropped evidence")
			}
			if aCalls.Load() == 0 || multi && bCalls.Load() == 0 || !multi && bCalls.Load() != 0 {
				t.Fatal("wrong peer selection")
			}
			check := func(r verify.Result) {
				t.Helper()
				if r.Outcome != verify.OutcomeAccept || !reflect.DeepEqual(r.Proven, []verify.Guarantee{verify.GuaranteeContentInclusion}) || !slices.Contains(r.TrustAssumptions, verify.TrustPersistedState) {
					t.Fatalf("unexpected retained query result: %+v", r)
				}
			}
			for _, e := range bundle.Commitments {
				check(state.VerifyCommitment(e))
			}
			if mode == "commitments" {
				if len(bundle.Segments) != 0 {
					t.Fatal("commitment-only request fetched segments")
				}
				return
			}
			if len(bundle.Segments) != 1 || len(bundle.Segments[0].Blocks) != 5 {
				t.Fatal("missing contract segment")
			}
			for _, r := range state.VerifySegment(bundle.Segments[0], bundle.Commitments).Blocks {
				check(r)
			}
		})
	}
}

func TestProofOnlyConfiguredAnchorFeedsPublicVerifier(t *testing.T) {
	c := loadProofQueryCorpus(t)
	peer, _ := c.peer(t, false)
	anchor := c.Chain.Anchor
	dir := t.TempDir()
	anchorPath := filepath.Join(dir, "anchor.json")
	bundlePath := filepath.Join(dir, "proof.json")
	statePath := filepath.Join(dir, "state.json")
	config, err := json.Marshal(anchor)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(anchorPath, config, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--proof-only", "--genesis-config", anchorPath, "--rpc", peer,
		"--height", "4009", "--count", "8", "--segments", c.Segments[0].RPCAddress + ":1-5", "--out", bundlePath}); err != nil {
		t.Fatal(err)
	}
	bundle, err := proof.LoadHeaderBundle(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Headers) != 0 || bundle.ClaimedGenesis != anchor.HeaderHash ||
		bundle.ClaimedGenesis == c.Chain.Vectors[0].Header.HeaderHash {
		t.Fatal("proof bundle did not carry the separately selected anchor")
	}
	state := c.retainedState(t)
	if err := state.Save(statePath); err != nil {
		t.Fatal(err)
	}
	selected := spv.GenesisTrustRoot{
		ChainID: anchor.ChainID, Height: anchor.Height, HeaderHash: anchor.HeaderHash,
	}
	fingerprint, err := spv.ContextFingerprint(selected, spv.VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	consumer, err := spv.LoadTrustedState(statePath, selected, spv.VerifyOptions{ExpectedContext: &fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	result, err := consumer.VerifySegment(raw, 0)
	if err != nil || result.Outcome != spv.OutcomeAccept || len(result.Items) != 5 {
		t.Fatalf("public segment verification: %+v %v", result, err)
	}
	for i, item := range result.Items {
		want := c.Segments[0].Vectors[i].Block
		if !item.HasTarget || item.TargetAddress != want.Address || item.TargetHeight != want.Height ||
			item.TargetHash != want.BlockHash || !slices.Contains(item.Proven, spv.GuaranteeContentInclusion) {
			t.Fatalf("unexpected public inclusion at index %d: %+v", i, item)
		}
		if got := item.Block; got == nil || got.BlockType != want.BlockType || got.ToAddress != want.ToAddress || got.Amount.Cmp(want.Amount) != 0 ||
			got.TokenStandard != want.TokenStandard || got.FromBlockHash != want.FromBlockHash || got.DataHash != want.DataHash {
			t.Fatalf("block %d has the fields %+v, want %+v", i, got, want)
		}
	}
	bundle.ClaimedGenesis = c.Chain.Vectors[0].Header.HeaderHash
	observedAnchor, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	rejected, err := consumer.VerifySegment(observedAnchor, 0)
	if err != nil || rejected.Outcome != spv.OutcomeReject || len(rejected.Proven) != 0 {
		t.Fatalf("fetched predecessor satisfied the selected anchor binding: %+v %v", rejected, err)
	}
}

// A consumer that resumed its state from the selected anchor needs header
// bundles that claim that anchor. Without --genesis-config the collector
// claims the observed window start, which the public verifier rejects.
func TestHeaderBundleConfiguredAnchorExtendsResumedPublicState(t *testing.T) {
	c := loadProofQueryCorpus(t)
	peer, _ := c.peer(t, false)
	anchor := c.Chain.Anchor
	selected := spv.GenesisTrustRoot{ChainID: anchor.ChainID, Height: anchor.Height, HeaderHash: anchor.HeaderHash}
	// W=1 lets one retained header end exactly at the collector's window start.
	opts := spv.VerifyOptions{Policy: spv.Policy{W: 1}}
	fingerprint, err := spv.ContextFingerprint(selected, opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.ExpectedContext = &fingerprint
	dir := t.TempDir()
	anchorPath := filepath.Join(dir, "anchor.json")
	config, err := json.Marshal(anchor)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(anchorPath, config, 0o600); err != nil {
		t.Fatal(err)
	}

	// The consumer's retained tip is the collector's window start (4001).
	first := proof.HeaderBundle{Version: proof.WireVersion, ChainID: anchor.ChainID, ClaimedGenesis: anchor.HeaderHash,
		Headers: []chain.Header{c.Chain.Vectors[0].Header}}
	raw, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := spv.NewVerifiedState(selected, opts)
	if err != nil {
		t.Fatal(err)
	}
	result, state, err := initial.Extend(raw)
	if err != nil || result.Outcome != spv.OutcomeAccept {
		t.Fatalf("initial extension: %+v %v", result, err)
	}
	statePath := filepath.Join(dir, "state.json")
	if err := state.Save(statePath); err != nil {
		t.Fatal(err)
	}
	resumed, err := spv.LoadTrustedState(statePath, selected, opts)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		flags   []string
		outcome spv.Outcome
	}{
		{"observed window start", nil, spv.OutcomeReject},
		{"selected anchor", []string{"--genesis-config", anchorPath}, spv.OutcomeAccept},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "headers.json")
			args := append([]string{"--rpc", peer, "--height", "4009", "--count", "8", "--out", out}, tc.flags...)
			if err := run(args); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			result, next, err := resumed.Extend(raw)
			if err != nil || result.Outcome != tc.outcome {
				t.Fatalf("resumed extension: %+v %v", result, err)
			}
			height, hash, ok := next.Tip()
			if tc.outcome == spv.OutcomeAccept && (!ok || height != 4009 || hash != c.Chain.Vectors[8].Header.HeaderHash) {
				t.Fatalf("accepted extension did not reach the collected tip: %d %x %v", height, hash, ok)
			}
			if tc.outcome != spv.OutcomeAccept && result.Reason != "ReasonGenesisMismatch" {
				t.Fatalf("unexpected rejection: %+v", result)
			}
		})
	}
}

// The range refusals stop at the usable boundaries: an anchor at the window
// start still yields headers for its fresh state, and an anchor just below
// the range end still yields proofs.
func TestGenesisConfigAcceptsAnchorAtRangeBoundaries(t *testing.T) {
	c := loadProofQueryCorpus(t)
	peer, _ := c.peer(t, false)
	collect := func(t *testing.T, vector int, flags ...string) []byte {
		t.Helper()
		h := c.Chain.Vectors[vector].Header
		config, err := json.Marshal(verify.GenesisTrustRoot{ChainID: h.ChainIdentifier, Height: h.Height, HeaderHash: h.HeaderHash})
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		configPath, out := filepath.Join(dir, "anchor.json"), filepath.Join(dir, "bundle.json")
		if err := os.WriteFile(configPath, config, 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--rpc", peer, "--height", "4009", "--count", "8", "--out", out, "--genesis-config", configPath}
		if err := run(append(args, flags...)); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	t.Run("headers from the window start", func(t *testing.T) {
		raw := collect(t, 0)
		start := c.Chain.Vectors[0].Header
		state, err := spv.NewVerifiedState(spv.GenesisTrustRoot{ChainID: start.ChainIdentifier, Height: start.Height, HeaderHash: start.HeaderHash},
			spv.VerifyOptions{Policy: spv.Policy{W: 1}})
		if err != nil {
			t.Fatal(err)
		}
		result, next, err := state.Extend(raw)
		if err != nil || result.Outcome != spv.OutcomeAccept {
			t.Fatalf("extension from the window start: %+v %v", result, err)
		}
		if height, _, ok := next.Tip(); !ok || height != 4009 {
			t.Fatalf("tip %d %v; want 4009", height, ok)
		}
	})
	t.Run("proofs ending one above the anchor", func(t *testing.T) {
		var bundle proof.HeaderBundle
		if err := json.Unmarshal(collect(t, 7, "--proof-only", "--commitments", c.Segments[0].RPCAddress), &bundle); err != nil {
			t.Fatal(err)
		}
		if bundle.ClaimedGenesis != c.Chain.Vectors[7].Header.HeaderHash || len(bundle.Headers) != 0 {
			t.Fatal("proof bundle does not claim the selected anchor")
		}
	})
}

func TestProofOnlyGenesisConfigRefusalsPreserveOutput(t *testing.T) {
	c := loadProofQueryCorpus(t)
	peer, calls := c.peer(t, false)
	anchor := c.Chain.Anchor
	wrongChain := anchor
	wrongChain.ChainID++
	observed := c.Chain.Vectors[0].Header
	wrongHash := verify.GenesisTrustRoot{ChainID: anchor.ChainID, Height: observed.Height, HeaderHash: observed.HeaderHash}
	wrongHash.HeaderHash[0] ^= 1
	atHeight := func(i int) verify.GenesisTrustRoot {
		h := c.Chain.Vectors[i].Header
		return verify.GenesisTrustRoot{ChainID: anchor.ChainID, Height: h.Height, HeaderHash: h.HeaderHash}
	}
	beyond := atHeight(8)
	beyond.Height += 100
	for _, tc := range []struct {
		name, reason string
		anchor       verify.GenesisTrustRoot
		flags        []string
		fetches      bool
	}{
		{"checkpoint export", "cannot export a --checkpoint", anchor, []string{"--checkpoint", "unused-checkpoint.json"}, false},
		{"proof checkpoint export", "cannot export a checkpoint", anchor, []string{"--proof-only", "--checkpoint", "unused-checkpoint.json"}, false},
		{"invalid anchor", "could not load --genesis-config", verify.GenesisTrustRoot{}, []string{"--proof-only"}, false},
		{"repeated", "invalid command syntax", anchor, []string{"--proof-only", "--genesis-config", "another-anchor.json"}, false},
		{"empty", "invalid command syntax", anchor, []string{"--proof-only", "--genesis-config", ""}, false},
		{"chain", "chain ID differs", wrongChain, []string{"--proof-only"}, true},
		{"observed height", "disagrees with --genesis-config", wrongHash, []string{"--proof-only"}, true},
		// The fetched window is 4001..4009 and its proofs cover 4002..4009.
		{"proofs end at anchor", "not below the fetched range end", atHeight(8), []string{"--proof-only"}, true},
		{"proofs below anchor", "not below the fetched range end", beyond, []string{"--proof-only"}, true},
		{"headers start below anchor", "above the fetched window start", atHeight(1), nil, true},
		{"headers below anchor", "above the fetched window start", beyond, nil, true},
		// Selected proofs end at their highest selected height, not at --height.
		{"selected proofs end at anchor", "not below the fetched range end", atHeight(3), []string{"--proof-only", "--momentum-heights", "4003,4004"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			configPath := filepath.Join(dir, "private-anchor.json")
			out := filepath.Join(dir, "previous-proof.json")
			config, err := json.Marshal(tc.anchor)
			if err != nil {
				t.Fatal(err)
			}
			prior := []byte("previous candidate")
			if err := os.WriteFile(configPath, config, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(out, prior, 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"--rpc", peer, "--height", "4009", "--count", "8",
				"--commitments", c.Segments[0].RPCAddress, "--out", out, "--genesis-config", configPath}
			before := calls.Load()
			if err := run(append(args, tc.flags...)); err == nil || !strings.Contains(err.Error(), tc.reason) ||
				strings.Contains(err.Error(), configPath) {
				t.Fatalf("unexpected refusal: %v", err)
			}
			if (calls.Load() > before) != tc.fetches {
				t.Fatal("unexpected RPC activity")
			}
			data, err := os.ReadFile(out)
			if err != nil || !bytes.Equal(data, prior) {
				t.Fatalf("refusal changed output: %v", err)
			}
		})
	}
}

func TestProofOnlyInvalidOptionsDoNotFetchOrPublish(t *testing.T) {
	peer, calls := bundleFixturePeer(t)
	t.Setenv("ZENON_SPV_RPC", "")
	t.Setenv("ZENON_SPV_PEERS", "")
	for _, mode := range []string{"no targets", "empty targets", "checkpoint file", "checkpoint stdout"} {
		for _, existing := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/existing=%t", mode, existing), func(t *testing.T) {
				dir := t.TempDir()
				paths := []string{filepath.Join(dir, "bundle.json"), filepath.Join(dir, "anchor.json")}
				before := []byte("previous output")
				for _, path := range paths {
					if existing {
						if err := os.WriteFile(path, before, 0o600); err != nil {
							t.Fatal(err)
						}
					}
				}
				args := []string{"--proof-only", "--rpc", peer, "--out", paths[0]}
				switch mode {
				case "empty targets":
					args = append(args, "--commitments", " , , ", "--segments", " , ")
				case "checkpoint file", "checkpoint stdout":
					destination := paths[1]
					if mode == "checkpoint stdout" {
						destination = "-"
					}
					args = append(args, "--commitments", "z1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqsggv2f", "--checkpoint", destination)
				}
				if err := run(args); err == nil || !strings.Contains(err.Error(), "--proof-only") {
					t.Fatalf("invalid mode was not refused: %v", err)
				}
				if calls.Load() != 0 {
					t.Fatal("invalid options reached RPC")
				}
				for _, path := range paths {
					raw, err := os.ReadFile(path)
					if existing && (err != nil || !bytes.Equal(raw, before)) || !existing && !os.IsNotExist(err) {
						t.Fatal("invalid options changed output")
					}
				}
			})
		}
	}
}

func TestProofOnlySourceDoesNotOverrideRetainedCommitment(t *testing.T) {
	c := loadProofQueryCorpus(t)
	state := c.retainedState(t)
	peer, _ := c.peer(t, true)
	path := filepath.Join(t.TempDir(), "candidate.json")
	if err := run([]string{"--proof-only", "--rpc", peer, "--height", "4009", "--count", "8", "--segments", c.Segments[0].RPCAddress + ":1-5", "--out", path}); err != nil {
		t.Fatal(err)
	}
	bundle, err := proof.LoadHeaderBundle(path)
	if err != nil || len(bundle.Commitments) != 5 || len(bundle.Segments) != 1 || len(bundle.Headers) != 0 {
		t.Fatalf("unexpected candidate: %v", err)
	}
	for _, evidence := range bundle.Commitments {
		r := state.VerifyCommitment(evidence)
		if r.Outcome != verify.OutcomeReject || r.Reason != verify.ReasonInvalidContent || len(r.Proven) != 0 {
			t.Fatal("peer content displaced the retained commitment", r)
		}
	}
	r := state.VerifySegment(bundle.Segments[0], bundle.Commitments)
	if r.Worst() != verify.OutcomeReject {
		t.Fatal("account query accepted the peer's altered content")
	}
	for _, block := range r.Blocks {
		if block.Outcome == verify.OutcomeAccept || len(block.Proven) != 0 {
			t.Fatal("altered candidate gained a block guarantee")
		}
	}
}

func TestUnconfirmedBlocksAreNamed(t *testing.T) {
	c := loadProofQueryCorpus(t)
	for _, altered := range []bool{false, true} { // An altered momentum lists another block hash.
		peer, _ := c.peer(t, altered)
		dir := t.TempDir()
		path := filepath.Join(dir, "bundle.json")
		diagnostics, err := os.Create(filepath.Join(dir, "stderr.txt"))
		if err != nil {
			t.Fatal(err)
		}
		stderr := os.Stderr
		os.Stderr = diagnostics
		err = run([]string{"--proof-only", "--rpc", peer, "--height", "4009", "--count", "8", "--segments", c.Segments[0].RPCAddress + ":1-5", "--out", path})
		os.Stderr = stderr
		if closeErr := diagnostics.Close(); err != nil || closeErr != nil {
			t.Fatal(err, closeErr)
		}
		bundle, err := proof.LoadHeaderBundle(path)
		if err != nil {
			t.Fatal(err)
		}
		missing := 0
		for _, block := range bundle.Segments[0].Blocks {
			if !slices.ContainsFunc(bundle.Commitments, func(e proof.CommitmentEvidence) bool { return e.Target.Hash == block.BlockHash }) {
				missing++
			}
		}
		text, err := os.ReadFile(diagnostics.Name())
		if err != nil {
			t.Fatal(err)
		}
		note := fmt.Sprintf("NOTE: %d of 5 blocks not confirmed", missing)
		if (missing > 0) != altered || strings.Contains(string(text), "NOTE:") != altered || altered && !strings.Contains(string(text), note) {
			t.Errorf("%d blocks without evidence, but stderr is\n%s", missing, text)
		}
	}
}

func TestProofOnlyLateFailuresPreserveOutput(t *testing.T) {
	t.Setenv("ZENON_SPV_RPC", "")
	t.Setenv("ZENON_SPV_PEERS", "")
	for _, mode := range []string{"late account RPC", "aggregate evidence", "encoded byte cap"} {
		for _, existing := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/existing=%t", mode, existing), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "bundle.json")
				before := []byte("existing candidate")
				if existing {
					if err := os.WriteFile(path, before, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				args := []string{"--proof-only", "--out", path}
				want := "fetch segment 2"
				if mode == "late account RPC" {
					peer, spec, _, calls := accountSegmentPeer(t, 2)
					query := fmt.Sprintf("%s:%d", spec.addressBech32, spec.startHeight)
					args = append(args, "--rpc", peer, "--height", "1006", "--count", "5", "--segments", query+","+query)
					t.Cleanup(func() {
						if calls.Load() != 2 {
							t.Error("continued after source failure")
						}
					})
				} else {
					members := 1001
					want = "aggregate flat evidence"
					if mode == "encoded byte cap" {
						members, want = 1000, "bundle exceeds size cap"
					}
					peer := expansionPeer(t, members)
					args = append(args, "--rpc", peer, "--height", "1002", "--count", "1", "--segments", "z1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqsggv2f:1")
				}
				if err := run(args); err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("expected bounded failure, got %v", err)
				}
				raw, err := os.ReadFile(path)
				if existing && (err != nil || !bytes.Equal(raw, before)) || !existing && !os.IsNotExist(err) {
					t.Fatal("failed candidate replaced or created output")
				}
			})
		}
	}
}
