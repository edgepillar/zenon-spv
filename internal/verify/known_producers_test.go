// SPDX-License-Identifier: MIT

package verify

import (
	"crypto/ed25519"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/proof"
)

func testProducer(name byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(rune(name)), ed25519.SeedSize)))
}

// headersSignedBy returns headers after the momentum with this height and hash, one for
// each letter. The letter selects the test key that signs the header.
func headersSignedBy(height uint64, previous chain.Hash, producers string, content map[uint64]chain.Hash) []chain.Header {
	var headers []chain.Header
	for i := range len(producers) {
		key := testProducer(producers[i])
		height++
		h := chain.Header{Version: 1, ChainIdentifier: 3, PreviousHash: previous, Height: height, TimestampUnix: 1700000000 + 10*height,
			ContentHash: content[height], PublicKey: key.Public().(ed25519.PublicKey)}
		h.HeaderHash = h.ComputeHash()
		h.Signature = ed25519.Sign(key, h.HeaderHash[:])
		headers, previous = append(headers, h), h.HeaderHash
	}
	return headers
}

var supportAnchor = GenesisTrustRoot{ChainID: 3, Height: 100, HeaderHash: chain.Hash{1}}

// stateSignedBy returns a state from height 101 on with these producers and options.
func stateSignedBy(t *testing.T, producers string, known KnownProducerOptions, retain int) VerifiedState {
	t.Helper()
	state, err := NewVerifiedState(supportAnchor, VerifyOptions{Policy: Policy{W: 1, RetainHeaders: retain}, KnownProducers: known})
	if err != nil {
		t.Fatal(err)
	}
	return extendSupport(t, state, headersSignedBy(supportAnchor.Height, supportAnchor.HeaderHash, producers, nil))
}

func extendSupport(t *testing.T, state VerifiedState, headers []chain.Header) VerifiedState {
	t.Helper()
	result, extended := state.Extend(headers)
	if result.Outcome != OutcomeAccept || slices.Contains(result.TrustAssumptions, TrustKnownProducers) {
		t.Fatalf("headers: %s %v", result, result.TrustAssumptions)
	}
	return extended
}

// knownTestProducers lists each letter once for every time that it occurs.
func knownTestProducers(t *testing.T, chainID uint64, producers string) KnownProducers {
	t.Helper()
	var entries []ProducerEntry
	for i := range len(producers) {
		entries = append(entries, ProducerEntry{Height: 5 + uint64(i), TimestampUnix: 50 + 10*uint64(i),
			ProducingAddr: chain.PubKeyToAddress(testProducer(producers[i]).Public().(ed25519.PublicKey))})
	}
	schedule, err := NewProducerSchedule(chainID, []ProducerCoverage{{FromHeight: 5, ThroughHeight: 4 + uint64(len(producers))}}, entries, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return KnownProducersIn(schedule)
}

func TestProducerSupport(t *testing.T) {
	known := knownTestProducers(t, 3, "ABCDEAAB")
	if known.Count() != 5 {
		t.Fatalf("%d producers, want 5", known.Count())
	}
	for _, tc := range []struct {
		signers string // from height 101 on; x, y and z are not known
		minimum int
		height  uint64 // 0 for none
		active  int
	}{
		{"ABCDE", 1, 105, 5},
		{"ABCDE", 2, 104, 5},
		{"ABCDE", 5, 101, 5},
		{"AABCDE", 5, 102, 5},
		{"ABCD", 5, 0, 4},
		// The same producer counts once.
		{"AAAA", 1, 104, 1},
		{"AAAA", 2, 0, 1},
		{"BAAAA", 2, 101, 2},
		{"ABABAB", 2, 105, 2},
		// Unknown producers neither count nor hide the known ones.
		{"AxByCz", 3, 101, 3},
		{"AxByCz", 2, 103, 3},
		{"xyzxyz", 1, 0, 0},
		// Made-up momentums at the end do not move the height, however many there are.
		{"ABCDE" + strings.Repeat("x", 200), 3, 103, 5},
		{"ABCDE" + strings.Repeat("xyz", 70), 1, 105, 5},
		// Two real producers among them are not enough for three.
		{"ABCDE" + "xxAxxBxx", 3, 105, 5},
		{"ABCDE" + "xxAxxBxx", 2, 108, 5},
	} {
		state := stateSignedBy(t, tc.signers, KnownProducerOptions{known, tc.minimum}, 4096)
		want := ProducerSupport{Listed: 5, Active: tc.active, Required: tc.minimum, ThroughHeight: tc.height}
		if got, ok := state.ProducerSupport(); !ok || got != want {
			t.Errorf("%.20s, %d producers: %+v %v, want %+v", tc.signers, tc.minimum, got, ok, want)
		}
	}
	// Only retained momentums count. Five of six remain here, and A signed the first one.
	state := stateSignedBy(t, "ABCDxx", KnownProducerOptions{known, 4}, 5)
	if got, _ := state.ProducerSupport(); got != (ProducerSupport{Listed: 5, Active: 3, Required: 4}) {
		t.Errorf("after eviction: %+v", got)
	}
	for name, state := range map[string]VerifiedState{"no known producers": stateSignedBy(t, "ABC", KnownProducerOptions{}, 4096), "zero state": {}} {
		if got, ok := state.ProducerSupport(); ok || got != (ProducerSupport{}) {
			t.Errorf("%s: %+v %v", name, got, ok)
		}
	}
}

func TestKnownProducersMustFitTheState(t *testing.T) {
	known := knownTestProducers(t, 3, "ABC")
	eight := knownTestProducers(t, 3, "ABCDEFGH")
	wide := Policy{W: 1, RetainHeaders: 4096}
	for name, tc := range map[string]struct {
		known   KnownProducers
		minimum int
		policy  Policy
		want    string
	}{
		"no minimum":           {known, 0, wide, "between 1 and the 3 that are listed"},
		"negative minimum":     {known, -1, wide, "between 1 and the 3 that are listed"},
		"more than are listed": {known, 4, wide, "between 1 and the 3 that are listed"},
		"another chain":        {knownTestProducers(t, 4, "ABC"), 1, wide, "for chain 4, and this state for chain 3"},
		"no list":              {KnownProducers{}, 1, wide, "missing"},
		"an empty list":        {KnownProducersIn(&ProducerSchedule{ChainID: 3}), 0, wide, "missing"},
		// The default keeps W+1 headers, so eight producers could never show there.
		"fewer retained headers": {eight, 8, DefaultPolicy(), "keeps 7 headers cannot show the support of 8 producers, because one producer often signs several headers; retain more, for example 4096"},
	} {
		opts := VerifyOptions{Policy: tc.policy, KnownProducers: KnownProducerOptions{tc.known, tc.minimum}}
		if state, err := NewVerifiedState(supportAnchor, opts); err == nil || !strings.Contains(err.Error(), tc.want) || state.data != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := LoadTrustedState(filepath.Join(t.TempDir(), "state.json"), supportAnchor, opts); err == nil {
			t.Errorf("%s: a state was opened", name)
		}
	}
	state, err := NewVerifiedState(supportAnchor, VerifyOptions{Policy: DefaultPolicy(), KnownProducers: KnownProducerOptions{eight, 7}})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := state.ProducerSupport(); !ok || got != (ProducerSupport{Listed: 8, Required: 7}) {
		t.Errorf("a state without headers: %+v %v", got, ok)
	}
}

// Momentum 101 contains the first block of an account, and momentum 103 both.
func TestBlocksWaitForKnownProducers(t *testing.T) {
	_, segment, _, _ := segmentFixture(t)
	first, second := segment.Blocks[0].AccountHeader(), segment.Blocks[1].AccountHeader()
	at101 := &proof.FlatContentEvidence{SortedHeaders: []chain.AccountHeader{first}}
	at103 := &proof.FlatContentEvidence{SortedHeaders: []chain.AccountHeader{first, second}}
	content := map[uint64]chain.Hash{101: chain.MomentumContentHash(at101.SortedHeaders), 103: chain.MomentumContentHash(at103.SortedHeaders)}
	evidence := []proof.CommitmentEvidence{{Height: 103, Target: first, Flat: at103}, {Height: 101, Target: first, Flat: at101}, {Height: 103, Target: second, Flat: at103}}

	start := func(known KnownProducerOptions, producers string) (VerifiedState, []chain.Header) {
		t.Helper()
		state, err := NewVerifiedState(supportAnchor, VerifyOptions{Policy: Policy{W: 1, RetainHeaders: 16}, KnownProducers: known})
		if err != nil {
			t.Fatal(err)
		}
		headers := headersSignedBy(supportAnchor.Height, supportAnchor.HeaderHash, producers, content)
		return extendSupport(t, state, headers), headers
	}
	// check compares the three ways to verify a block. through is the last momentum with
	// enough support, and 0 stands for a state that requires none.
	check := func(name string, state VerifiedState, through uint64) {
		t.Helper()
		batch, blocks := state.VerifyCommitments(evidence), state.VerifySegment(segment, evidence).Blocks
		if len(blocks) != 2 {
			t.Fatalf("%s: %d blocks", name, len(blocks))
		}
		expect := func(where string, r Result, height uint64, failedAt int) {
			t.Helper()
			switch {
			case r.FailedAt != failedAt:
				t.Errorf("%s: %s failed at %d", name, where, r.FailedAt)
			case through != 0 && height > through:
				message := fmt.Sprintf("fewer than %d known producers support momentum %d; the last one with enough support is %d", state.data.opts.KnownProducers.Minimum, height, through)
				if r.Outcome != OutcomeRefused || r.Reason != ReasonTooFewKnownProducers || r.Message != message || len(r.Proven) != 0 || len(r.TrustAssumptions) != 0 {
					t.Errorf("%s: %s in %d gave %s %v", name, where, height, r, r.TrustAssumptions)
				}
			case r.Outcome != OutcomeAccept || r.commitment.Height != height || slices.Contains(r.TrustAssumptions, TrustKnownProducers) != (through != 0):
				t.Errorf("%s: %s in %d gave %s at %d, %v", name, where, height, r, r.commitment.Height, r.TrustAssumptions)
			}
		}
		for i, e := range evidence {
			expect("commitment", state.VerifyCommitment(e), e.Height, -1)
			expect("batch", batch[i], e.Height, -1)
		}
		// The evidence names 103 for the first block, and then 101. The first one with support counts.
		firstHeight := uint64(103)
		if through != 0 && through < 103 {
			firstHeight = 101
		}
		expect("first block", blocks[0], firstHeight, 0)
		expect("second block", blocks[1], 103, 1)
		if got := slices.Contains(state.TrustAssumptions(), TrustKnownProducers); got != (through != 0) {
			t.Errorf("%s: the state names the known producers: %v", name, got)
		}
	}

	known := KnownProducerOptions{knownTestProducers(t, 3, "ABC"), 2}
	waiting, headers := start(known, "AxxB")
	check("A before the second block", waiting, 101)
	later := headersSignedBy(104, headers[3].HeaderHash, "xBxC", nil)
	still := extendSupport(t, waiting, later[:3])
	check("B twice", still, 101)
	supported := extendSupport(t, still, later[3:])
	check("B and C after the second block", supported, 107)
	check("the earlier state", waiting, 101)

	// Saving and loading keep the support. The file itself does not name the producers.
	path := filepath.Join(t.TempDir(), "state.json")
	if err := still.Save(path); err != nil {
		t.Fatal(err)
	}
	policy := Policy{W: 1, RetainHeaders: 16}
	for name, tc := range map[string]struct {
		known   KnownProducerOptions
		through uint64
	}{"loaded": {known, 101}, "one required": {KnownProducerOptions{known.Known, 1}, 106}, "none required": {}} {
		loaded, err := LoadTrustedState(path, supportAnchor, VerifyOptions{Policy: policy, KnownProducers: tc.known})
		if err != nil {
			t.Fatal(err)
		}
		check(name, loaded, tc.through)
	}
	// Many goroutines can ask one state while others extend it.
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			if r := still.VerifyCommitment(evidence[2]); r.Reason != ReasonTooFewKnownProducers {
				t.Errorf("concurrent query: %s", r)
			}
			if r, extended := still.Extend(later[3:]); r.Outcome != OutcomeAccept || extended.VerifyCommitment(evidence[2]).Outcome != OutcomeAccept {
				t.Errorf("concurrent extension: %s", r)
			}
			if got, ok := still.ProducerSupport(); !ok || got.ThroughHeight != 101 {
				t.Errorf("concurrent support: %+v", got)
			}
		})
	}
	readers.Wait()
	none, _ := start(KnownProducerOptions{}, "xxxx")
	check("no known producers", none, 0)
	// The second block is in the first momentum without enough support, and then in the last one with it.
	next, _ := start(known, "xAxB")
	check("support ends before the second block", next, 102)
	last, _ := start(known, "xxAB")
	check("support ends with the second block", last, 103)

	// Nothing has support here. Other reasons come first, and a contradiction stays one.
	made, _ := start(known, "xxxx")
	absent := evidence[2]
	absent.Target.Height++
	early := proof.CommitmentEvidence{Height: 104, Target: first, Flat: at101}
	for name, tc := range map[string]struct {
		evidence proof.CommitmentEvidence
		outcome  Outcome
		reason   ReasonCode
	}{
		"supported by nobody": {evidence[1], OutcomeRefused, ReasonTooFewKnownProducers},
		"not in the momentum": {absent, OutcomeReject, ReasonNotMember},
		"at the tip":          {early, OutcomeRefused, ReasonInsufficientFinality},
	} {
		if r := made.VerifyCommitment(tc.evidence); r.Outcome != tc.outcome || r.Reason != tc.reason {
			t.Errorf("%s: %s", name, r)
		}
	}
	if r := made.VerifyCommitment(evidence[1]); r.Message != "fewer than 2 known producers support momentum 101" {
		t.Errorf("no momentum has support: %q", r.Message)
	}
}
