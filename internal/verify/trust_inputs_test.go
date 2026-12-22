package verify

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/edgepillar/zenon-spv/internal/chain"
)

// fixedAuthorizer authorizes every header and reports the given source.
type fixedAuthorizer struct{ source ProducerSource }

func (fixedAuthorizer) Authorize(uint64, uint64, []byte) ProducerDecision { return ProducerAuthorized }
func (a fixedAuthorizer) Source() ProducerSource                          { return a.source }

func TestNewVerifiedStateRefusesUnusableProducerInputs(t *testing.T) {
	anchor, _, _ := buildChain(t, 0)
	otherNetwork := anchor
	otherNetwork.ChainID++
	changed := *fixtureSchedule(t, 6)
	changed.Entries = slices.Clone(changed.Entries)
	changed.Entries[0].TimestampUnix++ // no longer matches the schedule hash
	for _, tc := range []struct {
		name       string
		anchor     GenesisTrustRoot
		authorizer ProducerAuthorizer
	}{
		{"no authorizer", anchor, nil},
		{"no schedule", anchor, NewScheduleAuthorizer(nil)},
		{"schedule of another network", otherNetwork, NewScheduleAuthorizer(fixtureSchedule(t, 6))},
		{"changed schedule", anchor, NewScheduleAuthorizer(&changed)},
		{"unknown source", anchor, fixedAuthorizer{99}},
		{"no source", anchor, fixedAuthorizer{ProducerSourceNone}},
	} {
		opts := VerifyOptions{Policy: DefaultPolicy()}
		opts.ProducerAuth = ProducerAuthOptions{Mode: ProducerAuthRequired, Authorizer: tc.authorizer}
		if _, err := NewVerifiedState(tc.anchor, opts); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}

func TestNewVerifiedStateRefusesUnusableProfile(t *testing.T) {
	anchor, _, _ := buildChain(t, 0)
	for name, edit := range map[string]func(*ProtocolProfile){
		"valid": func(*ProtocolProfile) {}, "other chain": func(p *ProtocolProfile) { p.Anchor.ChainID++ },
		"other height": func(p *ProtocolProfile) { p.Anchor.Height-- }, "other hash": func(p *ProtocolProfile) { p.Anchor.HeaderHash[0] ^= 1 },
		"no source": func(p *ProtocolProfile) { p.Source = "" },
	} {
		p := fixtureProfile()
		p.Anchor = anchor
		edit(&p)
		opts := VerifyOptions{Policy: DefaultPolicy()}
		opts.Policy.ProtocolProfile = &p
		if _, err := NewVerifiedState(anchor, opts); (err == nil) != (name == "valid") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Only a schedule that an operator attests is an external trust input.
func TestProducerSourceDecidesTheReportedTrust(t *testing.T) {
	anchor, headers, _ := buildChain(t, 6)
	for source, external := range map[ProducerSource]bool{
		ProducerSourceOperatorAttested: true, ProducerSourceLocallyDerivedFromChain: false,
	} {
		opts := VerifyOptions{Policy: DefaultPolicy()}
		opts.ProducerAuth = ProducerAuthOptions{Mode: ProducerAuthRequired, Authorizer: fixedAuthorizer{source}}
		raw, window := VerifyHeadersWithOptions(headers, NewHeaderState(anchor, opts.Policy), opts)
		retained := AuthorizeRetainedWindow(window, opts)
		initial, err := NewVerifiedState(anchor, opts)
		if err != nil {
			t.Fatal(err)
		}
		extended, state := initial.Extend(headers)
		for name, r := range map[string]Result{"raw": raw, "retained": retained, "extended": extended} {
			if r.Outcome != OutcomeAccept || !slices.Contains(r.Proven, GuaranteeProducerAuthorization) ||
				slices.Contains(r.TrustAssumptions, TrustExternalProducerSchedule) != external {
				t.Errorf("source %d, %s: %s", source, name, r)
			}
		}
		if slices.Contains(state.TrustAssumptions(), TrustExternalProducerSchedule) != external {
			t.Errorf("source %d, state: %v", source, state.TrustAssumptions())
		}
	}
}

func TestProducerScheduleNeedsCoverage(t *testing.T) {
	s := ProducerSchedule{ChainID: 3}
	s.ScheduleHash = computeScheduleHash(s.ChainID, s.Coverage, s.Entries)
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "empty coverage") {
		t.Fatalf("schedule without coverage: %v", err)
	}
}

func fixtureProfile() ProtocolProfile {
	return ProtocolProfile{Version: 1, Anchor: GenesisTrustRoot{ChainID: 3, Height: 100, HeaderHash: chain.Hash{1}},
		ValidThrough: 200, V2FromHeight: 150, Source: "test"}
}

func TestProtocolProfileFieldRules(t *testing.T) {
	for name, edit := range map[string]func(*ProtocolProfile){
		"valid": func(*ProtocolProfile) {}, "longest source": func(p *ProtocolProfile) { p.Source = strings.Repeat("x", 1024) },
		"always v1": func(p *ProtocolProfile) { p.V2FromHeight = 0 },
	} {
		p := fixtureProfile()
		if edit(&p); p.Validate() != nil {
			t.Errorf("%s: refused", name)
		}
	}
	for name, edit := range map[string]func(*ProtocolProfile){
		"version":         func(p *ProtocolProfile) { p.Version = 2 },
		"anchor hash":     func(p *ProtocolProfile) { p.Anchor.HeaderHash = chain.Hash{} },
		"anchor height":   func(p *ProtocolProfile) { p.Anchor.Height = 0 },
		"empty range":     func(p *ProtocolProfile) { p.ValidThrough = p.Anchor.Height },
		"v2 at height 1":  func(p *ProtocolProfile) { p.V2FromHeight = 1 },
		"blank source":    func(p *ProtocolProfile) { p.Source = " \t" },
		"too long source": func(p *ProtocolProfile) { p.Source = strings.Repeat("x", 1025) },
	} {
		p := fixtureProfile()
		if edit(&p); !errors.Is(p.Validate(), ErrInvalidProtocolProfile) {
			t.Errorf("%s: accepted", name)
		}
	}
	p := fixtureProfile()
	for name, edit := range map[string]func(*GenesisTrustRoot){
		"chain":  func(a *GenesisTrustRoot) { a.ChainID++ },
		"height": func(a *GenesisTrustRoot) { a.Height++ },
		"hash":   func(a *GenesisTrustRoot) { a.HeaderHash[0] ^= 1 },
	} {
		anchor := p.Anchor
		if edit(&anchor); !errors.Is(validateProfileAnchor(&p, anchor), ErrProtocolProfileMismatch) {
			t.Errorf("profile accepted for another anchor %s", name)
		}
	}
	if err := validateProfileAnchor(&p, p.Anchor); err != nil {
		t.Error(err)
	}
	// The right anchor does not excuse an invalid profile.
	p.Source = ""
	if !errors.Is(validateProfileAnchor(&p, p.Anchor), ErrInvalidProtocolProfile) {
		t.Error("invalid profile accepted for its own anchor")
	}
}

func TestProtocolHeaderRules(t *testing.T) {
	p := fixtureProfile()
	v1 := chain.Header{Version: 1, ChainIdentifier: 3, Height: 149}
	v2 := chain.Header{Version: 2, ChainIdentifier: 3, Height: 150, NextFusionPrice: 1000, NextWorkPrice: 1000}
	for _, tc := range []struct {
		name    string
		header  chain.Header
		edit    func(*chain.Header)
		profile *ProtocolProfile
		want    error
	}{
		{"v1", v1, nil, &p, nil},
		{"v1 without a profile", v1, nil, nil, nil},
		{"v1 with a fusion price", v1, func(h *chain.Header) { h.NextFusionPrice = 1 }, nil, ErrInvalidResourcePrice},
		{"v1 with a work price", v1, func(h *chain.Header) { h.NextWorkPrice = 1 }, &p, ErrInvalidResourcePrice},
		{"v1 at the v2 height", v1, func(h *chain.Header) { h.Height = 150 }, &p, ErrHeaderVersionInactive},
		{"v2", v2, nil, &p, nil},
		{"v2 without a profile", v2, nil, nil, ErrProtocolProfileRequired},
		{"v2 before its height", v2, func(h *chain.Header) { h.Height = 149 }, &p, ErrHeaderVersionInactive},
		{"v2 with a low fusion price", v2, func(h *chain.Header) { h.NextFusionPrice = 999 }, &p, ErrInvalidResourcePrice},
		{"v2 with a low work price", v2, func(h *chain.Header) { h.NextWorkPrice = 999 }, &p, ErrInvalidResourcePrice},
		{"last covered height", v2, func(h *chain.Header) { h.Height = 200 }, &p, nil},
		{"above the covered range", v2, func(h *chain.Header) { h.Height = 201 }, &p, ErrProtocolProfileCoverage},
		{"first covered height", v1, func(h *chain.Header) { h.Height = 101 }, &p, nil},
		{"anchor height", v1, func(h *chain.Header) { h.Height = 100 }, &p, ErrProtocolProfileCoverage},
		{"other network", v1, func(h *chain.Header) { h.ChainIdentifier++ }, &p, ErrProtocolProfileMismatch},
		{"unknown version", v1, func(h *chain.Header) { h.Version = 3 }, &p, chain.ErrUnsupportedHeaderVersion},
	} {
		if tc.edit != nil {
			tc.edit(&tc.header)
		}
		if err := validateProtocolHeader(tc.header, tc.profile); !errors.Is(err, tc.want) || (err == nil) != (tc.want == nil) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
}

// A state and the selected policy must name the same profile and capacity.
func TestStateAndPolicyMustMatch(t *testing.T) {
	anchor, headers, _ := buildChain(t, 6)
	p := fixtureProfile()
	p.Anchor = anchor
	policy := Policy{W: WindowLow}
	state := NewHeaderState(anchor, policy)
	policy.ProtocolProfile = &p
	// A result that accepts nothing also relies on nothing.
	if r, _ := VerifyHeaders(headers, state, policy); r.Outcome != OutcomeRefused || r.Reason != ReasonProtocolProfileMismatch ||
		len(withProtocolTrust(r, &p).TrustAssumptions) != 0 {
		t.Errorf("other profile: %s", r)
	}
	for name, edit := range map[string]func(*HeaderState){
		"retention": func(s *HeaderState) { s.RetainHeaders++ }, "capacity": func(s *HeaderState) { s.Capacity++ },
	} {
		selected := Policy{W: WindowLow, RetainHeaders: 16}
		state := NewHeaderState(anchor, selected)
		edit(&state)
		if r, _ := VerifyHeaders(headers, state, selected); r.Outcome != OutcomeRefused || r.Reason != ReasonInvalidRetentionPolicy {
			t.Errorf("%s: %s", name, r)
		}
	}
}

// The retained headers no longer prove the anchor after its successors were
// evicted, so the file's own anchor must be compared field by field.
func TestSavedStateBelongsToItsAnchor(t *testing.T) {
	saved := signedRetainedState(t, 9, 2)
	path := filepath.Join(t.TempDir(), "state.json")
	for name, edit := range map[string]func(*GenesisTrustRoot){
		"same":   func(*GenesisTrustRoot) {},
		"height": func(a *GenesisTrustRoot) { a.Height-- },
		"hash":   func(a *GenesisTrustRoot) { a.HeaderHash[0] ^= 1 },
	} {
		state := saved
		edit(&state.Genesis)
		writeUncheckedState(t, path, state)
		if _, err := LoadOrInit(path, saved.Genesis, Policy{W: 2}); (err == nil) != (name == "same") {
			t.Errorf("anchor %s: %v", name, err)
		}
	}
	raw, err := json.Marshal(persistedState{Version: profileStateFileVersion, Genesis: saved.Genesis,
		Window: saved.RetainedWindow, Capacity: saved.Capacity})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHeaderState(path); err == nil {
		t.Error("a profile state file without a profile was accepted")
	}
}

// The zero handle holds no headers and makes no claim.
func TestZeroVerifiedStateIsEmpty(t *testing.T) {
	var s VerifiedState
	if h, ok := s.Tip(); ok || h.Height != 0 {
		t.Errorf("tip %d %v", h.Height, ok)
	}
	if h, ok := s.HeaderAtHeight(0); ok || h.Height != 0 {
		t.Errorf("header %d %v", h.Height, ok)
	}
	if !s.Empty() || !s.Snapshot().Empty() || s.TrustAssumptions() != nil {
		t.Errorf("snapshot %+v, trust %v", s.Snapshot(), s.TrustAssumptions())
	}
	if err := s.Save(filepath.Join(t.TempDir(), "state.json")); !errors.Is(err, ErrUninitializedState) {
		t.Errorf("save: %v", err)
	}
}
