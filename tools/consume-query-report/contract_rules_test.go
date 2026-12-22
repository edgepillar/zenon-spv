package main

import (
	"bytes"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"testing"
)

func pointer[T any](v T) *T { return &v }

// Several checks overlap, because the report, the expectations and the context
// digest name the same facts. Each rule must still refuse on its own. Here the
// settings get the fingerprint that fits them after each edit, so the digest
// cannot be what refuses.
func TestEachContextRuleRefusesAlone(t *testing.T) {
	zero, short := strings.Repeat("0", 64), strings.Repeat("1", 62)
	for _, tc := range []struct {
		name, fixture string
		valid         bool
		edit          func(*settings)
	}{
		{"unchanged", "v1", true, func(*settings) {}},
		{"profile ends at the anchor", "v1", true, func(c *settings) { c.Profile.ValidThrough = c.Anchor.Height }},
		{"no profile", "v1", true, func(c *settings) { c.Profile = nil }},
		{"locally derived schedule", "v1-schedule-checkpoints", true, func(c *settings) { c.Producer.Source = "LocallyDerivedFromChain" }},
		{"schema version", "v1", false, func(c *settings) { c.Version = 3 }},
		{"fingerprint status", "v1", false, func(c *settings) { c.FingerprintStatus = "unavailable" }},
		{"zero anchor height", "v1", false, func(c *settings) { c.Anchor.Height = 0 }},
		{"short anchor hash", "v1", false, func(c *settings) { c.Anchor.Hash = short }},
		{"zero anchor hash", "v1", false, func(c *settings) { c.Anchor.Hash = zero }},
		{"zero depth", "v1", false, func(c *settings) { c.Policy.W = 0 }},
		{"retention in version 1", "v1", false, func(c *settings) { c.Policy.RetainHeaders = pointer(int64(16)) }},
		{"no retention in version 2", "v2-retention", false, func(c *settings) { c.Policy.RetainHeaders = nil }},
		{"zero retention", "v2-retention", false, func(c *settings) { c.Policy.RetainHeaders = pointer(int64(0)) }},
		{"negative limit", "v1", false, func(c *settings) { c.Policy.StateBytes = -1 }},
		{"profile version", "v1", false, func(c *settings) { c.Profile.Version = 2 }},
		{"profile ends below the anchor", "v1", false, func(c *settings) { c.Profile.ValidThrough = c.Anchor.Height - 1 }},
		{"disabled with a source", "v1", false, func(c *settings) { c.Producer.Source = "OperatorAttested" }},
		{"disabled with a kind", "v1", false, func(c *settings) { c.Producer.Kind = "schedule" }},
		{"disabled with a schedule", "v1", false, func(c *settings) { c.Producer.ScheduleHash = pointer(strings.Repeat("1", 64)) }},
		{"unknown mode", "v1-schedule-checkpoints", false, func(c *settings) { c.Producer.Mode = "Optional" }},
		{"required without a kind", "v1-schedule-checkpoints", false, func(c *settings) { c.Producer.Kind = "disabled" }},
		{"required without a source", "v1-schedule-checkpoints", false, func(c *settings) { c.Producer.Source = "None" }},
		{"required without a schedule", "v1-schedule-checkpoints", false, func(c *settings) { c.Producer.ScheduleHash = nil }},
		{"short schedule hash", "v1-schedule-checkpoints", false, func(c *settings) { c.Producer.ScheduleHash = &short }},
		{"zero schedule hash", "v1-schedule-checkpoints", false, func(c *settings) { c.Producer.ScheduleHash = &zero }},
		{"repeated checkpoint", "v1-schedule-checkpoints", false, func(c *settings) { c.Checkpoints[1].Height = c.Checkpoints[0].Height }},
		{"checkpoint order", "v1-schedule-checkpoints", false, func(c *settings) { slices.Reverse(c.Checkpoints) }},
		{"short checkpoint hash", "v1-schedule-checkpoints", false, func(c *settings) { c.Checkpoints[0].Hash = short }},
		{"zero checkpoint hash", "v1-schedule-checkpoints", false, func(c *settings) { c.Checkpoints[0].Hash = zero }},
	} {
		c := fixtureContext(t, tc.fixture)
		tc.edit(&c)
		if c.Version != 2 || c.Policy.RetainHeaders != nil {
			c.Fingerprint = settingsFingerprint(c)
		}
		if validContext(c) != tc.valid {
			t.Errorf("%s: valid is %v", tc.name, !tc.valid)
		}
	}
}

func segmentInputs(t *testing.T) (queryReport, expectations) {
	r, e := matchingInputs(t)
	r.Command, e.Command = "verify-segment", "verify-segment"
	ref := &r.Results[0].Reference
	ref.Scope, ref.MomentumHeight, ref.BlockIndex = "segment", nil, pointer(uint64(math.MaxInt64))
	r.Results[0].FailedAt, e.Targets[0] = math.MaxInt64, *ref
	return r, e
}

func TestEachReferenceRuleRefusesAlone(t *testing.T) {
	commitment, _ := matchingInputs(t)
	segment, _ := segmentInputs(t)
	for name, tc := range map[string]struct {
		report queryReport
		valid  bool
		edit   func(*reference)
	}{
		"commitment": {commitment, true, func(*reference) {}}, "segment": {segment, true, func(*reference) {}},
		"address":               {commitment, false, func(r *reference) { r.Account.Address = r.Account.Address[1:] }},
		"hash":                  {commitment, false, func(r *reference) { r.Account.Hash = r.Account.Hash[1:] }},
		"commitment scope":      {commitment, false, func(r *reference) { r.Scope = "segment" }},
		"no momentum height":    {commitment, false, func(r *reference) { r.MomentumHeight = nil }},
		"commitment with block": {commitment, false, func(r *reference) { r.BlockIndex = pointer(uint64(0)) }},
		"segment scope":         {segment, false, func(r *reference) { r.Scope = "commitment" }},
		"no block index":        {segment, false, func(r *reference) { r.BlockIndex = nil }},
		"block index above int": {segment, false, func(r *reference) { r.BlockIndex = pointer(uint64(math.MaxInt64) + 1) }},
		"segment with momentum": {segment, false, func(r *reference) { r.MomentumHeight = pointer(uint64(1)) }},
	} {
		ref := tc.report.Results[0].Reference
		tc.edit(&ref)
		if validReference(ref, tc.report.Command) != tc.valid {
			t.Errorf("%s: valid is %v", name, !tc.valid)
		}
	}
	if validReference(commitment.Results[0].Reference, "verify-headers") {
		t.Error("reference of an unsupported command accepted")
	}

	base := reference{Scope: "a", Index: 1, BlockIndex: pointer(uint64(2)), MomentumHeight: pointer(uint64(3)), Account: accountHeader{Height: 4}}
	for name, edit := range map[string]func(*reference){
		"scope": func(r *reference) { r.Scope = "b" }, "index": func(r *reference) { r.Index++ }, "account": func(r *reference) { r.Account.Height++ },
		"block": func(r *reference) { r.BlockIndex = pointer(uint64(9)) }, "no block": func(r *reference) { r.BlockIndex = nil },
		"momentum": func(r *reference) { r.MomentumHeight = pointer(uint64(9)) }, "no momentum": func(r *reference) { r.MomentumHeight = nil },
	} {
		other := base
		if edit(&other); sameReference(base, other) || sameReference(other, base) {
			t.Errorf("another %s was not noticed", name)
		}
	}
	if same := base; !sameReference(base, same) {
		t.Error("a reference differs from itself")
	}
}

func TestEachContractRuleRefusesAlone(t *testing.T) {
	many := make([]reference, maxTargets+1)
	for name, edit := range map[string]func(*expectations){
		"version": func(e *expectations) { e.Version = 2 }, "context": func(e *expectations) { e.Context = e.Context[1:] },
		"zero tip height": func(e *expectations) { e.Tip.Height = 0 }, "zero tip hash": func(e *expectations) { e.Tip.Hash = strings.Repeat("0", 64) },
		"short tip hash": func(e *expectations) { e.Tip.Hash = e.Tip.Hash[1:] }, "no targets": func(e *expectations) { e.Targets = nil },
		"too many targets": func(e *expectations) {
			for i := range many {
				many[i] = e.Targets[0]
				many[i].Index = uint64(i)
			}
			e.Targets = many
		},
		"repeated target": func(e *expectations) { e.Targets = append(e.Targets, e.Targets[0]) },
		"invalid target":  func(e *expectations) { e.Targets[0].MomentumHeight = nil }, "repeated trust": func(e *expectations) { e.AllowedTrust = append(e.AllowedTrust, e.AllowedTrust[0]) },
		"unknown trust": func(e *expectations) { e.AllowedTrust = append(e.AllowedTrust, "TRUST_ME") }, "no inclusion": func(e *expectations) { e.Required = []string{"SIGNATURE_AUTHENTICITY"} },
		"repeated guarantee": func(e *expectations) { e.Required = append(e.Required, inclusion) },
	} {
		_, e := matchingInputs(t)
		if edit(&e); validExpectations(e) {
			t.Errorf("expectations with %s accepted", name)
		}
	}
	for name, edit := range map[string]func(*queryReport){
		"version": func(r *queryReport) { r.Version = 2 }, "context": func(r *queryReport) { r.Context.Policy.W++ },
		"tip": func(r *queryReport) { r.Tip.Height = 0 }, "no rows": func(r *queryReport) { r.Results = nil },
		"too many rows": func(r *queryReport) {
			row := r.Results[0]
			for i := range maxTargets {
				row.Reference.Index = uint64(i + 1)
				r.Results = append(r.Results, row)
			}
		},
		"repeated row": func(r *queryReport) { r.Results = append(r.Results, r.Results[0]) }, "invalid row": func(r *queryReport) { r.Results[0].Reference.Scope = "segment" },
		"unknown state trust": func(r *queryReport) { r.StateTrust = append(r.StateTrust, "TRUST_ME") }, "unknown row trust": func(r *queryReport) { r.Results[0].Trust = append(r.Results[0].Trust, "TRUST_ME") },
		"unknown guarantee": func(r *queryReport) { r.Results[0].Proven = append(r.Results[0].Proven, "FINALITY") }, "unprovable guarantee": func(r *queryReport) {
			r.Results[0].Proven = append(r.Results[0].Proven, "CANONICALITY")
			r.Results[0].NotProven = nil
		},
		"unknown missing guarantee": func(r *queryReport) { r.Results[0].NotProven = append(r.Results[0].NotProven, "FINALITY") },
	} {
		r, _ := matchingInputs(t)
		if edit(&r); validReport(r) {
			t.Errorf("report with %s accepted", name)
		}
	}
	for name, tc := range map[string]struct {
		category string
		edit     func(*queryReport)
	}{
		"nothing": {"", func(*queryReport) {}}, "command": {"report_mismatch", func(r *queryReport) { r.Command = "verify-segment" }},
		"error": {"report_mismatch", func(r *queryReport) {
			r.Error = &struct {
				Stage    string `json:"stage"`
				Category string `json:"category"`
			}{"state_lock", "operational"}
		}},
		"outcome": {"report_mismatch", func(r *queryReport) { r.Outcome = "REFUSED" }}, "failed at": {"report_mismatch", func(r *queryReport) { r.Results[0].FailedAt = 0 }},
		"position": {"target_mismatch", func(r *queryReport) { r.Results[0].Reference.Index++ }}, "momentum": {"target_mismatch", func(r *queryReport) { r.Results[0].Reference.MomentumHeight = pointer(uint64(1)) }},
		"no anchor trust": {"trust_mismatch", func(r *queryReport) { r.StateTrust = r.StateTrust[1:] }}, "no state trust": {"trust_mismatch", func(r *queryReport) { r.Results[0].Trust = r.Results[0].Trust[:1] }},
	} {
		r, e := matchingInputs(t)
		if tc.edit(&r); matchReport(r, e) != tc.category {
			t.Errorf("%s: got category %q, want %q", name, matchReport(r, e), tc.category)
		}
	}
	for _, c := range "/:`gG\u0660" {
		if hexString(string(c)+"0", len(string(c))+1) {
			t.Errorf("%q accepted as a hex digit", c)
		}
	}
}

// decodeExact checks the text twice: this scan, and the exact shape of each
// type. The scan must refuse ambiguous or oversized JSON without the other.
func TestScanRefusesAmbiguousJSONAlone(t *testing.T) {
	keys := func(n int) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(`,"` + strings.Repeat("k", i%100+1) + string(rune('a'+i/100)) + `":0`)
		}
		return "{" + b.String()[1:] + "}"
	}
	for name, tc := range map[string]struct {
		text  string
		valid bool
	}{
		"object": {`{"a":[1,"b",null,true]}`, true}, "repeated key": {`{"a":1,"a":2}`, false}, "nested repeated key": {`[{"b":{"a":1,"a":2}}]`, false},
		"longest key": {`{"` + strings.Repeat("k", 128) + `":0}`, true}, "too long key": {`{"` + strings.Repeat("k", 129) + `":0}`, false},
		"most keys": {keys(256), true}, "too many keys": {keys(257), false},
		"deepest": {strings.Repeat("[", 17) + strings.Repeat("]", 17), true}, "too deep": {strings.Repeat("[", 18) + strings.Repeat("]", 18), false},
		"too many values": {"[" + strings.Repeat("["+strings.Repeat("0,", 200)+"0],", 90) + "0]", false},
		"no end":          {`{"a":1`, false}, "no array end": {`[1`, false}, "nothing": {``, false}, "wrong end": {`[1}`, false},
	} {
		d := json.NewDecoder(bytes.NewReader([]byte(tc.text)))
		d.UseNumber()
		nodes := 0
		if scanValue(d, 0, &nodes) != tc.valid {
			t.Errorf("%s: valid is %v", name, !tc.valid)
		}
	}
}
