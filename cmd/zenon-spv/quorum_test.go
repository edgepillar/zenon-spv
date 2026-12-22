package main

import (
	"crypto/ed25519"
	"crypto/sha3"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

func TestWatchQuorumValidationPrecedesConfiguration(t *testing.T) {
	var requests atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	a, b := httptest.NewServer(handler), httptest.NewServer(handler)
	defer a.Close()
	defer b.Close()
	for _, peers := range [][]string{{a.URL}, {a.URL, b.URL}} {
		for _, q := range []int{-1, 0, 1, 2, 3} {
			t.Run(fmt.Sprintf("peers-%d/quorum-%d", len(peers), q), func(t *testing.T) {
				dir := t.TempDir()
				code, out, diagnostics := captureSetupRun(t, func() int {
					return runWatch([]string{"--peers", strings.Join(peers, ","), "--quorum", fmt.Sprint(q),
						"--state", filepath.Join(dir, "state.json"), "--genesis-config", filepath.Join(dir, "absent-anchor.json"), "--show-context"})
				})
				if q < 0 || q > len(peers) {
					if code != 64 || !strings.Contains(diagnostics, "--quorum must be 0 (unanimous) or between 1 and the number of peers") {
						t.Fatalf("invalid quorum reached configuration: code=%d diagnostics=%s", code, diagnostics)
					}
				} else if code != 70 || !strings.HasPrefix(diagnostics, "genesis: ") {
					t.Fatalf("valid quorum did not reach configuration: code=%d diagnostics=%s", code, diagnostics)
				}
				if out != "" || strings.Contains(diagnostics, "verification_context:") || requests.Load() != 0 {
					t.Fatal("failed setup reached evidence reporting or RPC activity")
				}
			})
		}
	}
}

func TestWatchDuplicatePeersFailBeforeConfiguration(t *testing.T) {
	const endpoint = "https://user:PRIVATE_PASSWORD@peer.invalid/rpc?token=PRIVATE_TOKEN"
	dir := t.TempDir()
	code, out, diagnostics := captureSetupRun(t, func() int {
		return runWatch([]string{"--peers", endpoint + "," + endpoint, "--quorum", "2",
			"--state", filepath.Join(dir, "PRIVATE_STATE"), "--genesis-config", filepath.Join(dir, "PRIVATE_ANCHOR"), "--show-context"})
	})
	if code != 64 || out != "" || !strings.Contains(diagnostics, "peer[2] duplicates the configured URL of peer[1]") || strings.Contains(diagnostics, "PRIVATE") {
		t.Fatalf("duplicate peers were not refused before private configuration: code=%d", code)
	}
}

// servedChain returns a state of six headers and a peer that serves two more.
func servedChain(t *testing.T) (anchor verify.GenesisTrustRoot, statePath, url string) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	anchor = verify.GenesisTrustRoot{ChainID: 3, Height: 100, HeaderHash: chain.Hash{1}}
	state := verify.NewHeaderState(anchor, verify.Policy{W: verify.WindowLow})
	served, previous := map[uint64]any{}, anchor.HeaderHash
	var newest any
	for i := range uint64(8) {
		h := chain.Header{Version: 1, ChainIdentifier: 3, PreviousHash: previous, Height: 101 + i, TimestampUnix: 1700000000 + 10*i,
			DataHash: sha3.Sum256(nil), ContentHash: chain.MomentumContentHash(nil), ChangesHash: chain.Hash{2}, PublicKey: key.Public().(ed25519.PublicKey)}
		h.HeaderHash = h.ComputeHash()
		h.Signature = ed25519.Sign(key, h.HeaderHash[:])
		previous = h.HeaderHash
		if i < 6 {
			state.Append(h)
		}
		newest = map[string]any{"version": 1, "chainIdentifier": 3, "hash": h.HeaderHash, "previousHash": h.PreviousHash, "height": h.Height,
			"timestamp": h.TimestampUnix, "data": "", "content": []any{}, "changesHash": h.ChangesHash, "publicKey": h.PublicKey, "signature": h.Signature}
		served[h.Height] = newest
	}
	statePath = filepath.Join(t.TempDir(), "state.json")
	if err := verify.SaveHeaderState(statePath, state); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Method string
			Params []uint64
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		result := newest
		if request.Method == "ledger.getMomentumsByHeight" {
			list := []any{}
			for h := request.Params[0]; h < request.Params[0]+request.Params[1]; h++ {
				list = append(list, served[h])
			}
			result = map[string]any{"list": list}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
	}))
	t.Cleanup(server.Close)
	return anchor, statePath, server.URL
}

// All peers must agree unless the operator asks for fewer.
func TestWatchQuorumDecidesWhetherAPeerMayBeMissing(t *testing.T) {
	missing := httptest.NewServer(http.NotFoundHandler())
	defer missing.Close()
	for _, tc := range []struct {
		quorum []string
		code   int
		tip    uint64
	}{
		{nil, 2, 106}, {[]string{"--quorum", "0"}, 2, 106}, {[]string{"--quorum", "2"}, 2, 106}, {[]string{"--quorum", "1"}, 0, 107},
	} {
		anchor, statePath, url := servedChain(t)
		anchorPath := filepath.Join(t.TempDir(), "anchor.json")
		raw, err := json.Marshal(map[string]any{"chain_id": anchor.ChainID, "height": anchor.Height, "header_hash": anchor.HeaderHash})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(anchorPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		args := append([]string{"--once", "--peers", url + "," + missing.URL, "--state", statePath, "--genesis-config", anchorPath, "--safety-margin", "1"}, tc.quorum...)
		code, _, diagnostics := captureSetupRun(t, func() int { return runWatch(args) })
		state, err := verify.LoadHeaderState(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if tip, _ := state.Tip(); code != tc.code || tip.Height != tc.tip {
			t.Errorf("quorum %v with one of two peers missing: exit %d at %d, want %d at %d\n%s", tc.quorum, code, tip.Height, tc.code, tc.tip, diagnostics)
		}
	}
}

func TestWatchNeedsAState(t *testing.T) {
	code, out, diagnostics := captureSetupRun(t, func() int { return runWatch([]string{"--rpc", "http://127.0.0.1:1"}) })
	if code != 64 || out != "" || !strings.Contains(diagnostics, "--state <path> is required") {
		t.Fatalf("exit %d: %s", code, diagnostics)
	}
}
