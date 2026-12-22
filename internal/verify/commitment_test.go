package verify

import (
	"crypto/ed25519"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/proof"
)

// commitmentFixture builds a verified HeaderState with a single
// committed account header at headers[2], and returns the matching
// CommitmentEvidence ready to feed VerifyCommitment.
func commitmentFixture(t *testing.T) (HeaderState, proof.CommitmentEvidence, []chain.AccountHeader) {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)

	const chainID = uint64(3)
	genesisHeight := uint64(100)
	genesisHash := chain.Hash{0x47, 0x45, 0x4e, 0x45, 0x53, 0x49, 0x53}
	genesis := GenesisTrustRoot{ChainID: chainID, Height: genesisHeight, HeaderHash: genesisHash}

	// Build 6 contiguous headers; embed a non-trivial Content slice
	// at index 2 (height 103) so we can attest a commitment there.
	committed := []chain.AccountHeader{
		{Address: chain.Address{0xa1}, Height: 5, Hash: chain.Hash{0xa1}},
		{Address: chain.Address{0xb2}, Height: 9, Hash: chain.Hash{0xb2}},
		{Address: chain.Address{0xc3}, Height: 12, Hash: chain.Hash{0xc3}},
	}
	committedContentHash := chain.MomentumContentHash(committed)

	// Build 9 contiguous headers; the commitment lands at headers[2]
	// (height 103). With WindowLow=6 and capacity=W+1=7, the retained
	// window after 9 appends spans heights 103..109. Tip=109 satisfies
	// the F2 post-target depth check (109 >= 103 + 6).
	headers := make([]chain.Header, 9)
	prev := genesisHash
	for i := 0; i < 9; i++ {
		h := chain.Header{
			Version:         1,
			ChainIdentifier: chainID,
			PreviousHash:    prev,
			Height:          genesisHeight + uint64(i+1),
			TimestampUnix:   uint64(1700000000 + 10*(i+1)),
			DataHash:        chain.Hash{byte(i + 1)},
			ContentHash:     chain.Hash{0xc0, byte(i)},
			ChangesHash:     chain.Hash{0xcc, byte(i)},
			PublicKey:       append([]byte{}, pub...),
		}
		if i == 2 {
			h.ContentHash = committedContentHash
		}
		h.HeaderHash = h.ComputeHash()
		h.Signature = ed25519.Sign(priv, h.HeaderHash[:])
		headers[i] = h
		prev = h.HeaderHash
	}

	policy := Policy{W: WindowLow}
	state := NewHeaderState(genesis, policy)
	res, newState := VerifyHeaders(headers, state, policy)
	if res.Outcome != OutcomeAccept {
		t.Fatalf("setup VerifyHeaders failed: %s", res)
	}

	target := committed[1] // pick a non-edge entry to make the linear scan non-trivial
	evidence := proof.CommitmentEvidence{
		Height: headers[2].Height,
		Target: target,
		Flat:   &proof.FlatContentEvidence{SortedHeaders: append([]chain.AccountHeader{}, committed...)},
	}
	return newState, evidence, committed
}

// commitmentFixturePolicy is a small helper for tests that want
// the policy used in the fixture. The fixture is sized so a
// commitment at height 103 satisfies tip(109) >= 103 + W=6.
func commitmentFixturePolicy() Policy { return Policy{W: WindowLow} }

func TestVerifyCommitment_Accept(t *testing.T) {
	state, evidence, _ := commitmentFixture(t)
	res := VerifyCommitment(state, evidence, commitmentFixturePolicy())
	if res.Outcome != OutcomeAccept || res.Reason != ReasonOK {
		t.Fatalf("expected ACCEPT/ReasonOK, got %s", res)
	}
}

func TestVerifyCommitment_HeightOutOfWindow(t *testing.T) {
	state, evidence, _ := commitmentFixture(t)
	evidence.Height = 9_999_999 // not in retained window
	res := VerifyCommitment(state, evidence, commitmentFixturePolicy())
	if res.Outcome != OutcomeRefused || res.Reason != ReasonHeightOutOfWindow {
		t.Fatalf("expected REFUSED/HeightOutOfWindow, got %s", res)
	}
	tip, _ := state.Tip()
	if want := fmt.Sprintf("height 9999999 not in retained window %d..%d", state.RetainedWindow[0].Height, tip.Height); res.Message != want {
		t.Fatalf("message = %q, want %q", res.Message, want)
	}
	res = VerifyCommitment(NewHeaderState(state.Genesis, commitmentFixturePolicy()), evidence, commitmentFixturePolicy())
	if res.Reason != ReasonHeightOutOfWindow || res.Message != "height 9999999 not in retained window" {
		t.Fatalf("empty window: got %s", res)
	}
}

func TestVerifyCommitment_MissingProof(t *testing.T) {
	state, evidence, _ := commitmentFixture(t)
	evidence.Flat = nil
	res := VerifyCommitment(state, evidence, commitmentFixturePolicy())
	if res.Outcome != OutcomeRefused || res.Reason != ReasonMissingProof {
		t.Fatalf("expected REFUSED/MissingProof, got %s", res)
	}
}

func TestVerifyCommitment_InvalidContent(t *testing.T) {
	state, evidence, committed := commitmentFixture(t)
	// Mutate one byte in the supplied evidence; recompute will give a
	// different content hash, breaking the bind to header.ContentHash.
	tamperedSlice := append([]chain.AccountHeader{}, committed...)
	tamperedSlice[0].Hash[0] ^= 0xff
	evidence.Flat = &proof.FlatContentEvidence{SortedHeaders: tamperedSlice}
	res := VerifyCommitment(state, evidence, commitmentFixturePolicy())
	if res.Outcome != OutcomeReject || res.Reason != ReasonInvalidContent {
		t.Fatalf("expected REJECT/InvalidContent, got %s", res)
	}
}

func TestVerifyCommitment_NotMember(t *testing.T) {
	state, evidence, _ := commitmentFixture(t)
	member := evidence.Target
	otherAddress, otherHeight, otherHash := member, member, member
	otherAddress.Address[0] ^= 1
	otherHeight.Height++
	otherHash.Hash[0] ^= 1
	for name, target := range map[string]chain.AccountHeader{
		// Target is internally well-formed but not in the committed slice.
		"no common field": {Address: chain.Address{0xff}, Height: 77, Hash: chain.Hash{0xfe, 0xed}},
		// A committed hash must not vouch for another address or height.
		"other address": otherAddress,
		"other height":  otherHeight,
		"other hash":    otherHash,
	} {
		evidence.Target = target
		res := VerifyCommitment(state, evidence, commitmentFixturePolicy())
		if res.Outcome != OutcomeReject || res.Reason != ReasonNotMember {
			t.Errorf("%s: expected REJECT/NotMember, got %s", name, res)
		}
	}
}

func TestVerifyCommitment_BatchMixed(t *testing.T) {
	state, accept, committed := commitmentFixture(t)
	notMember := accept
	notMember.Target = chain.AccountHeader{Address: chain.Address{0x99}}
	outOfWindow := accept
	outOfWindow.Height = 9_999_999

	results := VerifyCommitments(state, []proof.CommitmentEvidence{accept, notMember, outOfWindow}, commitmentFixturePolicy())
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}
	if results[0].Outcome != OutcomeAccept {
		t.Errorf("results[0]: %s", results[0])
	}
	if results[1].Outcome != OutcomeReject || results[1].Reason != ReasonNotMember {
		t.Errorf("results[1]: %s", results[1])
	}
	if results[2].Outcome != OutcomeRefused || results[2].Reason != ReasonHeightOutOfWindow {
		t.Errorf("results[2]: %s", results[2])
	}
	_ = committed
}

func TestVerifiedStateCommitmentBatchMatchesSingleQueries(t *testing.T) {
	window, evidence, committed := commitmentFixture(t)
	policy := commitmentFixturePolicy()
	policy.MaxFlatEvidenceMembers = len(committed)
	state := VerifiedState{data: &verifiedStateData{state: window, opts: VerifyOptions{Policy: policy}}}

	query := func(height uint64, target chain.AccountHeader, list []chain.AccountHeader) proof.CommitmentEvidence {
		return proof.CommitmentEvidence{Height: height, Target: target, Flat: &proof.FlatContentEvidence{SortedHeaders: list}}
	}
	sameList := slices.Clone(committed)
	changed := slices.Clone(committed)
	changed[len(changed)-1].Hash[0] ^= 1
	reordered := slices.Clone(committed)
	slices.Reverse(reordered)
	missing := evidence
	missing.Flat = nil
	height := evidence.Height
	tests := []struct {
		evidence proof.CommitmentEvidence
		reason   ReasonCode
	}{
		{evidence, ReasonOK},
		{query(height, committed[0], sameList), ReasonOK},
		{query(height, chain.AccountHeader{Height: 77}, sameList), ReasonNotMember},
		{query(height, committed[0], changed), ReasonInvalidContent},
		{query(height, committed[0], reordered), ReasonOK},
		{query(height-1, committed[0], reordered), ReasonHeightOutOfWindow},
		{query(height+1, committed[0], reordered), ReasonInsufficientFinality},
		{query(height, committed[0], append(slices.Clone(committed), committed[0])), ReasonOversizedEvidence},
		{query(height, committed[0], nil), ReasonInvalidContent},
		{missing, ReasonMissingProof},
		{query(height, committed[2], reordered), ReasonOK},
	}

	batch := make([]proof.CommitmentEvidence, len(tests))
	for i, test := range tests {
		batch[i] = test.evidence
	}
	before := state.Snapshot()
	results := state.VerifyCommitments(batch)
	if len(results) != len(batch) {
		t.Fatalf("batch returned %d results for %d commitments", len(results), len(batch))
	}
	for i, test := range tests {
		want := state.VerifyCommitment(test.evidence)
		if want.Reason != test.reason || !reflect.DeepEqual(results[i], want) {
			t.Fatalf("commitment %d: batch %s, individual %s, want %s", i, results[i], want, test.reason)
		}
	}
	if !reflect.DeepEqual(before, state.Snapshot()) || !slices.Equal(sameList, committed) {
		t.Fatal("batch changed the owned state or caller evidence")
	}

	reordered[0].Hash[0] ^= 1
	next := state.VerifyCommitments([]proof.CommitmentEvidence{query(height, committed[2], reordered)})
	if next[0].Reason != ReasonInvalidContent || len(next[0].Proven) != 0 {
		t.Fatalf("a later batch reused a changed list: %s", next[0])
	}
	var zero VerifiedState
	uninitialized := zero.VerifyCommitments(batch[:2])
	if len(uninitialized) != 2 || uninitialized[0].Reason != ReasonUninitializedState ||
		uninitialized[1].Reason != ReasonUninitializedState || len(zero.VerifyCommitments(nil)) != 0 {
		t.Fatal("zero state changed batch result semantics")
	}
}

// TestAttack_CommitmentWithoutPostWindowRefuses demonstrates F2: the
// spec's "W consecutive verified Momentum headers AFTER height h"
// must be enforced. With W=6 and the fixture's tip at 109, a
// commitment at height 105 has only 4 strict-after headers (106-109)
// and must REFUSE; a commitment at 103 (the oldest retained) has
// exactly 6 strict-after and must ACCEPT.
func TestAttack_CommitmentWithoutPostWindowRefuses(t *testing.T) {
	state, _, committed := commitmentFixture(t)
	flat := &proof.FlatContentEvidence{SortedHeaders: append([]chain.AccountHeader{}, committed...)}
	pol := commitmentFixturePolicy()

	// Insufficient depth: tip=109, evidence.Height=105, W=6 → REFUSED.
	insufficient := proof.CommitmentEvidence{Height: 105, Target: committed[1], Flat: flat}
	if res := VerifyCommitment(state, insufficient, pol); res.Outcome != OutcomeRefused || res.Reason != ReasonInsufficientFinality {
		t.Fatalf("F2: commitment with %d headers past target accepted; want REFUSED/InsufficientFinality, got %s",
			109-105, res)
	}

	// Sufficient depth: tip=109, evidence.Height=103, W=6 → ACCEPT.
	sufficient := proof.CommitmentEvidence{Height: 103, Target: committed[1], Flat: flat}
	if res := VerifyCommitment(state, sufficient, pol); res.Outcome != OutcomeAccept {
		t.Fatalf("F2: commitment at oldest retained slot rejected; want ACCEPT, got %s", res)
	}
}

// The former TestFlatContentHash_EmptySliceMatchesEmptyHash and
// TestFlatContentHash_OrderInvariant tests moved to
// internal/chain/content_hash_test.go (Branch 7); the canonical
// content-hash function now lives in that package.

// A batch reuses the content that it checked for the item before. That must not
// carry over to a momentum with other content.
func TestCommitmentBatchChecksContentForEachMomentum(t *testing.T) {
	anchor, headers, _, evidence := delayedSegmentFixture(t)
	opts := VerifyOptions{Policy: DefaultPolicy()}
	opts.Policy.W, opts.Policy.RetainHeaders = 2, 10
	initial, err := NewVerifiedState(anchor, opts)
	if err != nil {
		t.Fatal(err)
	}
	result, state := initial.Extend(headers[:10])
	if result.Outcome != OutcomeAccept {
		t.Fatal(result)
	}
	moved := evidence[0]
	moved.Height = evidence[1].Height
	results := state.VerifyCommitments([]proof.CommitmentEvidence{evidence[0], moved, evidence[0]})
	for i, want := range []ReasonCode{ReasonOK, ReasonInvalidContent, ReasonOK} {
		if results[i].Reason != want {
			t.Errorf("commitment %d: got %s, want %s", i, results[i], want)
		}
	}
}
