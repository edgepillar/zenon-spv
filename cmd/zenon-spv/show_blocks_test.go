// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

func TestShowBlocksIsOnlyForVerifySegment(t *testing.T) {
	f := nodeRetainedQueryFixture(t, true)
	args := append(slices.Clone(f.args), "--retained-only", "--show-blocks")
	for _, command := range []string{"verify-headers", "verify-commitment", "verify-state-value"} {
		var out, diagnostics bytes.Buffer
		if code := runVerification(command, append(slices.Clone(args), f.bundlePath), &out, &diagnostics); code != 64 || out.Len() != 0 ||
			diagnostics.String() != command+" does not take --show-blocks, because only verify-segment checks blocks\n" {
			t.Errorf("%s: exit %d: %s%s", command, code, &out, &diagnostics)
		}
		if r := readVerificationReport(t, command, append(slices.Clone(args), f.bundlePath), 64); r.Error == nil || r.Error.Stage != "arguments" || len(r.Results) != 0 {
			t.Errorf("%s: %+v", command, r)
		}
		// The option changes nothing if it is off.
		diagnostics.Reset()
		off := append(slices.Clone(f.args), "--show-blocks=false", f.bundlePath)
		if code := runVerification(command, off, &out, &diagnostics); code != 2 || strings.Contains(out.String()+diagnostics.String(), "show-blocks") {
			t.Errorf("%s with the option off: exit %d: %s%s", command, code, &out, &diagnostics)
		}
	}
	// A presentation option may be repeated.
	r := readVerificationReport(t, "verify-segment", append(slices.Clone(args), "--show-blocks", f.bundlePath), 0)
	for i, row := range r.Results {
		if row.Block == nil || row.Momentum == nil || row.Block.Height != row.Reference.AccountHeader.Height || row.Momentum.Height != 4003 {
			t.Errorf("row %d: %+v %+v", i, row.Block, row.Momentum)
		}
	}
	if len(r.Results) != 5 {
		t.Errorf("%d rows, want 5", len(r.Results))
	}
}

func TestShowBlockNeedsAnAcceptedInclusion(t *testing.T) {
	out := newVerificationOutput("verify-segment", nil, nil)
	out.configure(true, false, "")
	for _, r := range []verify.Result{{Outcome: verify.OutcomeRefused}, {Outcome: verify.OutcomeReject}, {Outcome: verify.OutcomeAccept}} {
		out.record(reportReference{Scope: "segment"}, r)
		out.showBlock(verify.VerifiedState{}, chain.AccountBlock{}, r)
		if row := out.report.Results[len(out.report.Results)-1]; row.Block != nil || row.Momentum != nil {
			t.Errorf("%s without a momentum shows %+v %+v", r.Outcome, row.Block, row.Momentum)
		}
	}
}
