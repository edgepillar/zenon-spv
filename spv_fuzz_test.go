// SPDX-License-Identifier: MIT

package spv_test

import (
	"slices"
	"testing"

	"github.com/edgepillar/zenon-spv"
)

// FuzzPublicBundleInputs drives every bundle method of the public API with
// arbitrary bytes and indexes against a state extended from the fixture.
// HeaderBundle is the consumer's raw input, so this covers decoding, limits,
// index handling and result aggregation above the internal parsers.
func FuzzPublicBundleInputs(f *testing.F) {
	anchor, opts, headers, proofs := publicFixture(f)
	headerWire, proofWire := wire(f, headers), wire(f, proofs)
	state := extendFixture(f, anchor, opts, headerWire)
	tipHeight, tipHash, ok := state.Tip()
	if !ok {
		f.Fatal("fixture state has no tip")
	}
	for _, seed := range []struct {
		data  []byte
		index int
	}{
		{headerWire, 0}, {proofWire, 0}, {proofWire, 1}, {proofWire, -1},
		{[]byte(`{}`), 0}, {[]byte(`null`), 0}, {nil, 0},
	} {
		f.Add(seed.data, seed.index)
	}
	f.Fuzz(func(t *testing.T, data []byte, index int) {
		result, next, err := state.Extend(data)
		checkPublicResult(t, "extend", result, err)
		if err != nil || result.Outcome != spv.OutcomeAccept {
			// Extend returns the original state unless the whole extension is accepted.
			if height, hash, ok := next.Tip(); !ok || height != tipHeight || hash != tipHash {
				t.Fatalf("refused extension changed the tip: %d %x %v", height, hash, ok)
			}
		}
		if height, hash, ok := state.Tip(); !ok || height != tipHeight || hash != tipHash {
			t.Fatal("extension mutated the original state")
		}

		result, err = state.VerifyCommitment(data, index)
		checkPublicResult(t, "commitment", result, err)
		result, err = state.VerifyCommitments(data)
		checkPublicResult(t, "commitments", result, err)
		result, err = state.VerifySegment(data, index)
		checkPublicResult(t, "segment", result, err)

		var zero spv.VerifiedState
		result, err = zero.VerifyCommitments(data)
		if err != nil || result.Outcome != spv.OutcomeRefused || result.HasTarget {
			t.Fatalf("uninitialized state: %+v %v", result, err)
		}
	})
}

// A Go error carries no decision. Otherwise the outcome is one of the three
// public values, a target only accompanies ACCEPT, no guarantee is both proven
// and not proven, and an accepted aggregate accepts every item.
func checkPublicResult(t *testing.T, method string, result spv.Result, err error) {
	t.Helper()
	if err != nil {
		if result.Outcome != "" || result.HasTarget || len(result.Items) != 0 {
			t.Fatalf("%s: error with a decision: %+v %v", method, result, err)
		}
		return
	}
	checkPublicDecision(t, method, result)
	for _, item := range result.Items {
		checkPublicDecision(t, method+" item", item)
		if len(item.Items) != 0 {
			t.Fatalf("%s: nested items", method)
		}
		if result.Outcome == spv.OutcomeAccept && item.Outcome != spv.OutcomeAccept {
			t.Fatalf("%s: accepted aggregate with a %s item", method, item.Outcome)
		}
	}
}

func checkPublicDecision(t *testing.T, method string, result spv.Result) {
	t.Helper()
	switch result.Outcome {
	case spv.OutcomeAccept, spv.OutcomeReject, spv.OutcomeRefused:
	default:
		t.Fatalf("%s: unexpected outcome %q", method, result.Outcome)
	}
	if result.Reason == "" || result.HasTarget && result.Outcome != spv.OutcomeAccept {
		t.Fatalf("%s: inconsistent decision: %+v", method, result)
	}
	for _, guarantee := range result.Proven {
		if slices.Contains(result.NotProven, guarantee) {
			t.Fatalf("%s: %s is both proven and not proven", method, guarantee)
		}
	}
}
