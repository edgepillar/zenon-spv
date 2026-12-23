package verify

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/edgepillar/zenon-spv/internal/chain"
)

// timedChain signs linked headers with the given times.
func timedChain(t *testing.T, times ...uint64) (GenesisTrustRoot, []chain.Header) {
	t.Helper()
	anchor, headers, key := buildChain(t, len(times))
	previous := anchor.HeaderHash
	for i, unix := range times {
		h := &headers[i]
		h.PreviousHash, h.TimestampUnix = previous, unix
		h.HeaderHash = h.ComputeHash()
		h.Signature = ed25519.Sign(key, h.HeaderHash[:])
		previous = h.HeaderHash
	}
	return anchor, headers
}

// A node refuses a momentum without a time, and one that is not later than the momentum
// before it.
func TestMomentumTimesMustIncrease(t *testing.T) {
	policy := Policy{W: 2, RetainHeaders: 8}
	for _, tc := range []struct {
		name     string
		times    []uint64
		failedAt int
	}{
		{"one second later", []uint64{100, 101, 102, 103}, -1},
		{"first possible time", []uint64{1, 2, 3, 4}, -1},
		{"no time after the anchor", []uint64{0, 101, 102, 103}, 0},
		{"same time", []uint64{100, 110, 110, 120}, 2},
		{"earlier", []uint64{100, 110, 109, 120}, 2},
		{"last one earlier", []uint64{100, 110, 120, 119}, 3},
		{"no time later", []uint64{100, 110, 0, 120}, 2},
	} {
		// The result is the same in one batch and in batches of two.
		for _, size := range []int{4, 2} {
			anchor, headers := timedChain(t, tc.times...)
			state := NewHeaderState(anchor, policy)
			result := Result{}
			start := 0
			for ; start < len(headers) && result.Outcome == OutcomeAccept; start += size {
				before := state
				result, state = VerifyHeaders(headers[start:start+size], state, policy)
				if result.Outcome != OutcomeAccept && !reflect.DeepEqual(state, before) {
					t.Errorf("%s: a refused batch changed the state", tc.name)
				}
			}
			if tc.failedAt < 0 {
				if result.Outcome != OutcomeAccept {
					t.Errorf("%s, batches of %d: %s", tc.name, size, result)
				}
				continue
			}
			if at := start - size + result.FailedAt; result.Outcome != OutcomeReject || result.Reason != ReasonTimestampNotIncreasing || at != tc.failedAt {
				t.Errorf("%s, batches of %d: %s at %d, want REJECT at %d", tc.name, size, result, at, tc.failedAt)
			}
		}
	}

	// A source that changes only the time gives a wrong hash.
	anchor, headers := timedChain(t, 100, 110, 120)
	headers[1].TimestampUnix = 90
	if result, _ := VerifyHeaders(headers, NewHeaderState(anchor, policy), policy); result.Reason != ReasonInvalidHash {
		t.Errorf("changed time: %s", result)
	}
}

func TestStateWithDecreasingTimesIsNotOpenedOrSaved(t *testing.T) {
	for _, times := range [][]uint64{{100, 110, 110}, {100, 90, 120}, {0, 110, 120}} {
		anchor, headers := timedChain(t, times...)
		state := NewHeaderState(anchor, Policy{W: 2})
		for _, h := range headers {
			state.Append(h)
		}
		path := filepath.Join(t.TempDir(), "state.json")
		if err := SaveHeaderState(path, state); !errors.Is(err, ErrInvalidRetainedState) || !strings.Contains(err.Error(), "time") {
			t.Errorf("%v: save gave %v", times, err)
		}
		if err := writeValidatedHeaderState(path, state, os.Open); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadHeaderState(path); !errors.Is(err, ErrInvalidRetainedState) || !strings.Contains(err.Error(), "time") {
			t.Errorf("%v: load gave %v", times, err)
		}
	}
}
