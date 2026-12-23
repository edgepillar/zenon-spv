package verify

import "github.com/edgepillar/zenon-spv/internal/chain"

// RetainedSummary describes the effective window under the handle's captured
// policy. It does not authenticate file provenance, recover evicted ancestry,
// or establish a proof result. Pointer fields contain detached values. The times
// are the ones that the producers signed, in seconds since 1970. They are separate
// fields, because readers compare Tip with the same pair in other reports.
type RetainedSummary struct {
	Count               int                 `json:"count"`
	Capacity            int                 `json:"capacity"`
	Oldest              *chain.HashHeight   `json:"oldest"`
	OldestTimestampUnix uint64              `json:"oldest_timestamp_unix"`
	Tip                 *chain.HashHeight   `json:"tip"`
	TipTimestampUnix    uint64              `json:"tip_timestamp_unix"`
	DepthEligible       *RetainedDepthRange `json:"depth_eligible"`
}

// RetainedMomentum identifies a retained momentum and gives its time.
type RetainedMomentum struct {
	Hash          chain.Hash `json:"hash"`
	Height        uint64     `json:"height"`
	TimestampUnix uint64     `json:"timestamp_unix"`
}

// RetainedMomentum returns the momentum at a height, if the state still holds it.
func (s VerifiedState) RetainedMomentum(height uint64) (RetainedMomentum, bool) {
	h, ok := s.HeaderAtHeight(height)
	return RetainedMomentum{Hash: h.HeaderHash, Height: h.Height, TimestampUnix: h.TimestampUnix}, ok
}

// RetainedDepthRange includes retained heights with at least W headers after
// them. This is only a depth condition; it is not inclusion or finality.
type RetainedDepthRange struct {
	FromHeight    uint64 `json:"from_height"`
	ThroughHeight uint64 `json:"through_height"`
}

// RetainedSummary returns a constant-size diagnostic without copying headers,
// signatures, or the protocol profile. An initialized empty state has no bounds
// or depth-eligible range; a zero handle returns ErrUninitializedState.
func (s VerifiedState) RetainedSummary() (RetainedSummary, error) {
	if s.data == nil {
		return RetainedSummary{}, ErrUninitializedState
	}
	window := s.data.state.RetainedWindow
	summary := RetainedSummary{Count: len(window), Capacity: s.data.state.Capacity}
	if len(window) == 0 {
		return summary, nil
	}
	first, last := window[0], window[len(window)-1]
	summary.Oldest = &chain.HashHeight{Hash: first.HeaderHash, Height: first.Height}
	summary.Tip = &chain.HashHeight{Hash: last.HeaderHash, Height: last.Height}
	summary.OldestTimestampUnix, summary.TipTimestampUnix = first.TimestampUnix, last.TimestampUnix
	if last.Height-first.Height >= s.data.opts.Policy.W {
		summary.DepthEligible = &RetainedDepthRange{FromHeight: first.Height,
			ThroughHeight: last.Height - s.data.opts.Policy.W}
	}
	return summary, nil
}
