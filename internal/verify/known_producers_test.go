// SPDX-License-Identifier: MIT

package verify

import (
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/edgepillar/zenon-spv/internal/chain"
)

func testProducer(name byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(rune(name)), ed25519.SeedSize)))
}

// stateSignedBy returns a state from height 101 on, with one header for each letter.
// The letter selects the test key that signs it.
func stateSignedBy(t *testing.T, producers string) VerifiedState {
	t.Helper()
	anchor := GenesisTrustRoot{ChainID: 3, Height: 100, HeaderHash: chain.Hash{1}}
	state, err := NewVerifiedState(anchor, VerifyOptions{Policy: Policy{W: 1, RetainHeaders: 4096}})
	if err != nil {
		t.Fatal(err)
	}
	previous := anchor.HeaderHash
	var headers []chain.Header
	for i := range len(producers) {
		key := testProducer(producers[i])
		h := chain.Header{Version: 1, ChainIdentifier: 3, PreviousHash: previous, Height: 101 + uint64(i),
			TimestampUnix: 1700000000 + 10*uint64(i), PublicKey: key.Public().(ed25519.PublicKey)}
		h.HeaderHash = h.ComputeHash()
		h.Signature = ed25519.Sign(key, h.HeaderHash[:])
		headers, previous = append(headers, h), h.HeaderHash
	}
	result, state := state.Extend(headers)
	if result.Outcome != OutcomeAccept {
		t.Fatal(result)
	}
	return state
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
		want := ProducerSupport{Listed: 5, Active: tc.active, ThroughHeight: tc.height}
		if got, err := stateSignedBy(t, tc.signers).ProducerSupport(known, tc.minimum); err != nil || got != want {
			t.Errorf("%.20s, %d producers: %+v %v, want %+v", tc.signers, tc.minimum, got, err, want)
		}
	}
}

func TestProducerSupportRefusesUnusableLists(t *testing.T) {
	known, state := knownTestProducers(t, 3, "ABC"), stateSignedBy(t, "ABC")
	for name, tc := range map[string]struct {
		state   VerifiedState
		known   KnownProducers
		minimum int
	}{
		"no minimum":              {state, known, 0},
		"negative minimum":        {state, known, -1},
		"more than are listed":    {state, known, 4},
		"another chain":           {state, knownTestProducers(t, 4, "ABC"), 1},
		"an empty list":           {state, KnownProducers{}, 1},
		"a state without a value": {VerifiedState{}, known, 1},
	} {
		if got, err := tc.state.ProducerSupport(tc.known, tc.minimum); err == nil || got != (ProducerSupport{}) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	// The default keeps W+1 headers. Ten producers could never show there.
	small, err := NewVerifiedState(GenesisTrustRoot{ChainID: 3, Height: 100, HeaderHash: chain.Hash{1}}, VerifyOptions{Policy: DefaultPolicy()})
	if err != nil {
		t.Fatal(err)
	}
	eight := knownTestProducers(t, 3, "ABCDEFGH")
	if got, err := small.ProducerSupport(eight, 8); err == nil || got != (ProducerSupport{}) {
		t.Errorf("more producers than retained headers: %+v %v", got, err)
	}
	if got, err := small.ProducerSupport(eight, 7); err != nil || got != (ProducerSupport{Listed: 8}) {
		t.Errorf("as many producers as retained headers: %+v %v", got, err)
	}
	empty, err := NewVerifiedState(GenesisTrustRoot{ChainID: 3, Height: 100, HeaderHash: chain.Hash{1}}, VerifyOptions{Policy: DefaultPolicy()})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := empty.ProducerSupport(known, 1); err != nil || got != (ProducerSupport{Listed: 3}) {
		t.Errorf("a state without headers: %+v %v", got, err)
	}
}
