package verify

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edgepillar/zenon-spv/internal/chain"
)

func TestMainnetCheckpoints_SortedAndImmutable(t *testing.T) {
	a := MainnetCheckpoints()
	b := MainnetCheckpoints()
	for i := 1; i < len(a); i++ {
		if a[i-1].Height >= a[i].Height {
			t.Errorf("not sorted: %d >= %d", a[i-1].Height, a[i].Height)
		}
	}
	// Mutating the returned slice must not bleed into the next call.
	if len(a) > 0 {
		a[0].Height = 0xdeadbeef
		if b[0].Height == 0xdeadbeef {
			t.Error("MainnetCheckpoints returned a shared mutable slice")
		}
	}
}

func TestCheckpointAtHeight(t *testing.T) {
	cps := []Checkpoint{
		{Height: 100, HeaderHash: chain.Hash{0xaa}},
		{Height: 200, HeaderHash: chain.Hash{0xbb}},
	}
	if c, ok := CheckpointAtHeight(cps, 100); !ok || c.HeaderHash[0] != 0xaa {
		t.Errorf("hit miss: %+v", c)
	}
	if _, ok := CheckpointAtHeight(cps, 150); ok {
		t.Error("expected miss for height between checkpoints")
	}
	if _, ok := CheckpointAtHeight(nil, 100); ok {
		t.Error("expected miss on empty list")
	}
}

func TestVerifyHeaders_CheckpointEnforcement(t *testing.T) {
	// Build a synthetic mainnet-like chain and inject a checkpoint
	// the headers will fail to satisfy. We can't use the real
	// mainnetCheckpoints from outside the package; instead exercise
	// the same code path by setting state.Genesis.ChainID to a
	// non-mainnet value (so MainnetCheckpoints isn't consulted) and
	// confirming the unhappy path requires deliberate setup.
	//
	// To exercise CheckpointMismatch directly, we test the reason
	// code via a synthetic check: build the same chain with a
	// custom ChainID matching MainnetChainID and pre-load a stale
	// checkpoint into the package-private list via a test helper.
	//
	// Simpler approach: test the boundary logic only — when a chain
	// runs on a non-mainnet ChainID, no checkpoint enforcement
	// fires (the embedded list is mainnet-only). Confirms the
	// branch guard at the top of VerifyHeaders does not over-reach.
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	const testnetChainID = uint64(99) // not MainnetChainID
	genesis := GenesisTrustRoot{
		ChainID: testnetChainID, Height: 0, HeaderHash: chain.Hash{0x47, 0x45, 0x4e},
	}
	headers := make([]chain.Header, 6)
	prev := genesis.HeaderHash
	for i := 0; i < 6; i++ {
		h := chain.Header{
			Version: 1, ChainIdentifier: testnetChainID,
			PreviousHash: prev, Height: uint64(i + 1),
			TimestampUnix: uint64(1700000000 + 10*i),
			DataHash:      chain.Hash{byte(i + 1)},
			ContentHash:   chain.Hash{0xc0, byte(i)},
			ChangesHash:   chain.Hash{0xcc, byte(i)},
			PublicKey:     append([]byte{}, pub...),
		}
		h.HeaderHash = h.ComputeHash()
		h.Signature = ed25519.Sign(priv, h.HeaderHash[:])
		headers[i] = h
		prev = h.HeaderHash
	}
	policy := Policy{W: WindowLow}
	state := NewHeaderState(genesis, policy)
	res, _ := VerifyHeaders(headers, state, policy)
	if res.Outcome != OutcomeAccept {
		t.Fatalf("non-mainnet chain should not be checkpoint-checked, got %s", res)
	}
}

// Headers start above the anchor, so an anchor at a checkpoint height needs its
// own comparison. Other networks have no embedded checkpoints.
func TestAnchorMustMatchEmbeddedCheckpoint(t *testing.T) {
	for _, cp := range MainnetCheckpoints() {
		other := cp.HeaderHash
		other[0] ^= 1
		for _, tc := range []struct {
			name   string
			anchor GenesisTrustRoot
			ok     bool
		}{
			{"matching", GenesisTrustRoot{ChainID: MainnetChainID, Height: cp.Height, HeaderHash: cp.HeaderHash}, true},
			{"conflicting", GenesisTrustRoot{ChainID: MainnetChainID, Height: cp.Height, HeaderHash: other}, false},
			{"next height", GenesisTrustRoot{ChainID: MainnetChainID, Height: cp.Height + 1, HeaderHash: other}, true},
			{"another network", GenesisTrustRoot{ChainID: 3, Height: cp.Height, HeaderHash: other}, true},
		} {
			t.Run(fmt.Sprintf("%d/%s", cp.Height, tc.name), func(t *testing.T) {
				if _, err := NewVerifiedState(tc.anchor, VerifyOptions{Policy: DefaultPolicy()}); (err == nil) != tc.ok ||
					err != nil && !strings.Contains(err.Error(), "differs from the embedded checkpoint") {
					t.Fatalf("construct: %v", err)
				}
				path := filepath.Join(t.TempDir(), "state.json")
				if err := SaveHeaderState(path, NewHeaderState(tc.anchor, DefaultPolicy())); (err == nil) != tc.ok {
					t.Fatalf("save: %v", err)
				}
			})
		}
	}
}

// TestCheckpointMismatchInjected exercises the CheckpointMismatch
// reason by temporarily injecting a checkpoint into the
// mainnetCheckpoints list and ensuring a real mainnet-shaped chain
// fails. We restore the original list at end-of-test via t.Cleanup.
func TestCheckpointMismatchInjected(t *testing.T) {
	saved := mainnetCheckpoints
	t.Cleanup(func() { mainnetCheckpoints = saved })
	// Inject a checkpoint at height 3 with a hash the synthetic
	// chain will not produce.
	mainnetCheckpoints = []Checkpoint{
		{Height: 3, HeaderHash: chain.Hash{0xff, 0xff, 0xff}},
	}

	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	genesis := GenesisTrustRoot{
		ChainID: MainnetChainID, Height: 0, HeaderHash: chain.Hash{0x47, 0x45, 0x4e},
	}
	headers := make([]chain.Header, 6)
	prev := genesis.HeaderHash
	for i := 0; i < 6; i++ {
		h := chain.Header{
			Version: 1, ChainIdentifier: MainnetChainID,
			PreviousHash: prev, Height: uint64(i + 1),
			TimestampUnix: uint64(1700000000 + 10*i),
			DataHash:      chain.Hash{byte(i + 1)},
			ContentHash:   chain.Hash{0xc0, byte(i)},
			ChangesHash:   chain.Hash{0xcc, byte(i)},
			PublicKey:     append([]byte{}, pub...),
		}
		h.HeaderHash = h.ComputeHash()
		h.Signature = ed25519.Sign(priv, h.HeaderHash[:])
		headers[i] = h
		prev = h.HeaderHash
	}
	policy := Policy{W: WindowLow}
	state := NewHeaderState(genesis, policy)
	res, _ := VerifyHeaders(headers, state, policy)
	if res.Outcome != OutcomeReject || res.Reason != ReasonCheckpointMismatch {
		t.Fatalf("expected REJECT/CheckpointMismatch at height 3, got %s", res)
	}
	if res.FailedAt != 2 { // height 3 is index 2 in headers slice (heights 1..6)
		t.Errorf("FailedAt: got %d, want 2", res.FailedAt)
	}
}

// TestCheckpointMatchPasses confirms that a header whose hash
// matches the embedded checkpoint at that height passes through.
func TestCheckpointMatchPasses(t *testing.T) {
	saved := mainnetCheckpoints
	t.Cleanup(func() { mainnetCheckpoints = saved })

	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	genesis := GenesisTrustRoot{
		ChainID: MainnetChainID, Height: 0, HeaderHash: chain.Hash{0x47, 0x45, 0x4e},
	}
	headers := make([]chain.Header, 6)
	prev := genesis.HeaderHash
	for i := 0; i < 6; i++ {
		h := chain.Header{
			Version: 1, ChainIdentifier: MainnetChainID,
			PreviousHash: prev, Height: uint64(i + 1),
			TimestampUnix: uint64(1700000000 + 10*i),
			DataHash:      chain.Hash{byte(i + 1)},
			ContentHash:   chain.Hash{0xc0, byte(i)},
			ChangesHash:   chain.Hash{0xcc, byte(i)},
			PublicKey:     append([]byte{}, pub...),
		}
		h.HeaderHash = h.ComputeHash()
		h.Signature = ed25519.Sign(priv, h.HeaderHash[:])
		headers[i] = h
		prev = h.HeaderHash
	}
	// Inject a checkpoint that MATCHES the synthetic chain at height 3.
	mainnetCheckpoints = []Checkpoint{
		{Height: 3, HeaderHash: headers[2].HeaderHash},
	}
	policy := Policy{W: WindowLow}
	state := NewHeaderState(genesis, policy)
	res, _ := VerifyHeaders(headers, state, policy)
	if res.Outcome != OutcomeAccept {
		t.Fatalf("expected ACCEPT (checkpoint matched), got %s", res)
	}
}

// The signed mainnet momentum at the newest embedded checkpoint, as two public
// nodes returned it. The embedded hash must be the one that its fields give.
const mainnetCheckpointHeader = `{"version": 1, "chainIdentifier": 1, "hash": "00d55c7d5a49ea85fb8d0949f064b909a806afbefbb5fd93811815afa34fa528",
	"previousHash": "38992f6e974d522cc3fc1c1af67c2790d6e06dfd51b32f765ece0ecaeeccdf01",
	"height": 13000000, "timestamp": 1776024330,
	"dataHash": "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
	"contentHash": "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
	"changesHash": "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
	"publicKey": "kFIgzLCIMS5j5ZmRnTuOzzyFAZpfvXD+iXbfIyqUPAA=",
	"signature": "29LUazRBBapyeDtUvMlaZ1PWUvX7AJP1JEpq00GeJ1wMGMfM6O5mz5EY77zVCaOgAtxPqL6ChJSL4cUBSSXCCw=="}`

func TestMainnetHeaderMatchesNewestCheckpoint(t *testing.T) {
	var h chain.Header
	if err := json.Unmarshal([]byte(mainnetCheckpointHeader), &h); err != nil {
		t.Fatal(err)
	}
	checkpoints := MainnetCheckpoints()
	if cp := checkpoints[len(checkpoints)-1]; cp.Height != h.Height || cp.HeaderHash != h.ComputeHash() {
		t.Fatalf("newest checkpoint %s is not the header at %d", cp, h.Height)
	}
	anchor := GenesisTrustRoot{ChainID: MainnetChainID, Height: h.Height - 1, HeaderHash: h.PreviousHash}
	policy := Policy{W: 1}
	r, state := VerifyHeaders([]chain.Header{h}, NewHeaderState(anchor, policy), policy)
	if r.Outcome != OutcomeAccept {
		t.Fatalf("real header: %s", r)
	}
	if err := state.validateRetainedState(); err != nil {
		t.Fatalf("saved state with the real header: %v", err)
	}
}
