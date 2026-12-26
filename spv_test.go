// SPDX-License-Identifier: MIT

package spv_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/edgepillar/zenon-spv"
	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/proof"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

func readFixture(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("examples", "verify-bundle", "testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func publicFixture(t testing.TB) (spv.GenesisTrustRoot, spv.VerifyOptions, proof.HeaderBundle, proof.HeaderBundle) {
	t.Helper()
	opts := spv.VerifyOptions{ProtocolProfileJSON: readFixture(t, "profile")}
	var profile verify.ProtocolProfile
	if err := json.Unmarshal(opts.ProtocolProfileJSON, &profile); err != nil {
		t.Fatal(err)
	}
	a := profile.Anchor
	headers, err := proof.UnmarshalHeaderBundleJSON(readFixture(t, "headers"))
	if err != nil {
		t.Fatal(err)
	}
	proofs, err := proof.UnmarshalHeaderBundleJSON(readFixture(t, "proofs"))
	if err != nil {
		t.Fatal(err)
	}
	return spv.GenesisTrustRoot{ChainID: a.ChainID, Height: a.Height, HeaderHash: a.HeaderHash}, opts, headers, proofs
}

// acceptedSegment returns the fixture block that VerifySegment accepts against
// the fixture's second commitment, with its account address.
func acceptedSegment(t testing.TB) (chain.Address, chain.AccountBlock) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("internal", "testdata", "conformance", "delayed-inclusion.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Segments []struct {
			Address chain.Address
			Vectors []struct{ Block chain.AccountBlock }
		}
	}
	if err := json.Unmarshal(data, &corpus); err != nil {
		t.Fatal(err)
	}
	segment := corpus.Segments[0]
	return segment.Address, segment.Vectors[2].Block
}

func wire(t testing.TB, bundle proof.HeaderBundle) spv.HeaderBundle {
	t.Helper()
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func extendFixture(t testing.TB, anchor spv.GenesisTrustRoot, opts spv.VerifyOptions, headers spv.HeaderBundle) spv.VerifiedState {
	t.Helper()
	initial, err := spv.NewVerifiedState(anchor, opts)
	if err != nil {
		t.Fatal(err)
	}
	result, state, err := initial.Extend(headers)
	if err != nil || result.Outcome != spv.OutcomeAccept {
		t.Fatalf("extend failed: %+v %v", result, err)
	}
	if _, _, ok := initial.Tip(); ok {
		t.Fatal("extension mutated the original state")
	}
	return state
}

func TestPublicMixedVersionAndRetainedDepth(t *testing.T) {
	anchor, opts, headers, proofs := publicFixture(t)
	opts.Policy.RetainHeaders = 16
	prefix := headers
	prefix.Headers = headers.Headers[:16]
	state := extendFixture(t, anchor, opts, wire(t, prefix))
	result, err := state.VerifyCommitment(wire(t, proofs), 0)
	if err != nil || result.Outcome != spv.OutcomeRefused || result.Reason != "ReasonInsufficientFinality" || result.HasTarget {
		t.Fatalf("immature commitment: %+v %v", result, err)
	}

	suffix := headers
	suffix.Headers = headers.Headers[16:]
	headerBytes := wire(t, suffix)
	extended, next, err := state.Extend(headerBytes)
	if err != nil || extended.Outcome != spv.OutcomeAccept {
		t.Fatalf("suffix: %+v %v", extended, err)
	}
	clear(headerBytes)
	if height, _, ok := state.Tip(); !ok || height != 5016 {
		t.Fatal("previous window changed")
	}
	if height, hash, ok := next.Tip(); !ok || height != 5017 || hash != headers.Headers[16].HeaderHash {
		t.Fatal("new tip differs from the fixture")
	}
	if _, ok := next.HeaderAtHeight(5001); ok {
		t.Fatal("evicted header remained visible")
	}
	result, err = next.VerifyCommitment(wire(t, proofs), 0)
	want := proofs.Commitments[0].Target
	if err != nil || result.Outcome != spv.OutcomeAccept || !result.HasTarget ||
		result.TargetAddress != want.Address || result.TargetHeight != want.Height || result.TargetHash != want.Hash ||
		result.MomentumHeight != 5011 || result.MomentumHash != headers.Headers[10].HeaderHash ||
		!slices.Equal(result.Proven, []spv.Guarantee{spv.GuaranteeContentInclusion}) ||
		!slices.Contains(result.TrustAssumptions, spv.TrustExternalProtocolProfile) {
		t.Fatalf("accepted inclusion: %+v %v", result, err)
	}
	if hash, ok := next.HeaderAtHeight(5011); !ok || hash != result.MomentumHash {
		t.Fatal("inclusion did not identify the retained momentum")
	}
	result.Proven[0] = "caller mutation"
	again, err := next.VerifyCommitment(wire(t, proofs), 0)
	if err != nil || !slices.Equal(again.Proven, []spv.Guarantee{spv.GuaranteeContentInclusion}) {
		t.Fatal("caller modified subsequent results")
	}
}

func TestTimeAtHeight(t *testing.T) {
	anchor, opts, headers, _ := publicFixture(t)
	opts.Policy.RetainHeaders = len(headers.Headers) - 1 // the first header is no longer retained
	state := extendFixture(t, anchor, opts, wire(t, headers))
	for i, h := range headers.Headers {
		got, ok := state.TimeAtHeight(h.Height)
		if i == 0 {
			if ok || !got.IsZero() {
				t.Errorf("evicted height %d has the time %v", h.Height, got)
			}
			continue
		}
		if !ok || got.Unix() != int64(h.TimestampUnix) || got.Location() != time.UTC {
			t.Errorf("height %d: %v %v, want %d", h.Height, got, ok, h.TimestampUnix)
		}
	}
	tip, _, _ := state.Tip()
	for _, height := range []uint64{0, anchor.Height, tip + 1, math.MaxUint64} {
		if got, ok := state.TimeAtHeight(height); ok || !got.IsZero() {
			t.Errorf("height %d outside the state has the time %v", height, got)
		}
	}
	if got, ok := (spv.VerifiedState{}).TimeAtHeight(tip); ok || !got.IsZero() {
		t.Errorf("the zero state has the time %v", got)
	}

	// A header of an invented network can have a time that is not usable.
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	invented := proof.HeaderBundle{Version: proof.WireVersion, ChainID: 77, ClaimedGenesis: chain.Hash{1}}
	previous := invented.ClaimedGenesis
	for i, unix := range []uint64{1700000000, math.MaxUint64} {
		h := chain.Header{Version: 1, ChainIdentifier: 77, PreviousHash: previous, Height: uint64(i) + 2, TimestampUnix: unix, PublicKey: key.Public().(ed25519.PublicKey)}
		h.HeaderHash = h.ComputeHash()
		h.Signature = ed25519.Sign(key, h.HeaderHash[:])
		previous = h.HeaderHash
		invented.Headers = append(invented.Headers, h)
	}
	state = extendFixture(t, spv.GenesisTrustRoot{ChainID: 77, Height: 1, HeaderHash: invented.ClaimedGenesis},
		spv.VerifyOptions{Policy: spv.Policy{W: 1}}, wire(t, invented))
	if got, ok := state.TimeAtHeight(2); !ok || got.Unix() != 1700000000 {
		t.Errorf("usable time: %v %v", got, ok)
	}
	if got, ok := state.TimeAtHeight(3); ok || !got.IsZero() {
		t.Errorf("unusable time: %v %v", got, ok)
	}
}

func TestPublicBatchAndSegmentIdentifyAcceptedCandidate(t *testing.T) {
	anchor, opts, headers, proofs := publicFixture(t)
	state := extendFixture(t, anchor, opts, wire(t, headers))
	accepted := proofs.Commitments[0]
	pruned, rejected := accepted, accepted
	pruned.Height = 5010
	rejected.Target.Hash[0] ^= 1
	proofs.Commitments = []proof.CommitmentEvidence{pruned, accepted, rejected}
	batch, err := state.VerifyCommitments(wire(t, proofs))
	if err != nil || batch.Outcome != spv.OutcomeReject || batch.Reason != "ReasonNotMember" ||
		len(batch.Items) != 3 || batch.HasTarget || len(batch.Proven) != 0 ||
		batch.Items[0].Outcome != spv.OutcomeRefused || batch.Items[0].HasTarget ||
		batch.Items[1].Outcome != spv.OutcomeAccept || batch.Items[1].MomentumHash != headers.Headers[10].HeaderHash ||
		batch.Items[2].Outcome != spv.OutcomeReject || batch.Items[2].HasTarget {
		t.Fatalf("batch: %+v %v", batch, err)
	}

	address, block := acceptedSegment(t)
	proofs.Segments = []proof.AccountSegment{{Address: address, Blocks: []chain.AccountBlock{block}}}
	result, err := state.VerifySegment(wire(t, proofs), 0)
	if err != nil || result.Outcome != spv.OutcomeAccept || len(result.Items) != 1 || result.HasTarget {
		t.Fatalf("segment: %+v %v", result, err)
	}
	item := result.Items[0]
	if !item.HasTarget || item.MomentumHeight != accepted.Height || item.MomentumHash != headers.Headers[10].HeaderHash ||
		item.TargetHash != accepted.Target.Hash || !slices.Contains(item.Proven, spv.GuaranteeSignatureAuthenticity) {
		t.Fatalf("segment selected the wrong candidate: %+v", item)
	}

	// The accepted block's fields are the ones the verifier hashed.
	if result.Block != nil || batch.Items[1].Block != nil || item.Block == nil ||
		item.Block.BlockType != block.BlockType || item.Block.ToAddress != block.ToAddress ||
		item.Block.Amount.Cmp(block.Amount) != 0 || item.Block.TokenStandard != block.TokenStandard ||
		item.Block.FromBlockHash != block.FromBlockHash || item.Block.DataHash != block.DataHash {
		t.Fatalf("accepted block fields %+v differ from %+v", item.Block, block)
	}
	tampered := proofs
	tamperedBlock := block
	tamperedBlock.Amount = new(big.Int).Add(block.Amount, big.NewInt(1))
	tampered.Segments = []proof.AccountSegment{{Address: address, Blocks: []chain.AccountBlock{tamperedBlock}}}
	if changed, err := state.VerifySegment(wire(t, tampered), 0); err != nil ||
		changed.Outcome != spv.OutcomeReject || changed.Items[0].Block != nil {
		t.Fatalf("a changed amount kept its block fields: %+v %v", changed, err)
	}
}

func TestAccountBlockMustBeTheSelectedOne(t *testing.T) {
	anchor, opts, headers, proofs := publicFixture(t)
	state := extendFixture(t, anchor, opts, wire(t, headers))
	address, block := acceptedSegment(t)
	earlier := block
	earlier.Height-- // not in any momentum of this bundle
	other := address
	other[19] ^= 1
	proofs.Segments = []proof.AccountSegment{{Address: other}, {Address: address, Blocks: []chain.AccountBlock{earlier, block}}}
	evidence := wire(t, proofs)
	result, err := state.VerifyAccountBlock(evidence, address, block.Height)
	if err != nil || result.Outcome != spv.OutcomeAccept || !result.HasTarget || result.TargetAddress != address ||
		result.TargetHeight != block.Height || result.TargetHash != block.BlockHash || result.MomentumHeight != 5011 || result.FailedAt != -1 ||
		result.Block == nil || result.Block.ToAddress != block.ToAddress || result.Block.Amount.Cmp(block.Amount) != 0 {
		t.Fatalf("selected block: %+v %v", result, err)
	}
	for name, selected := range map[string]struct {
		account [20]byte
		height  uint64
	}{"other height": {address, block.Height + 1}, "other account": {other, block.Height}, "nothing": {}} {
		result, err := state.VerifyAccountBlock(evidence, selected.account, selected.height)
		if err != nil || result.Outcome != spv.OutcomeRefused || result.Reason != spv.ReasonMissingEvidence || result.HasTarget || result.Block != nil {
			t.Errorf("%s: %+v %v", name, result, err)
		}
	}
	// The block is in the bundle, but no momentum confirms it.
	if result, err := state.VerifyAccountBlock(evidence, address, earlier.Height); err != nil || result.Outcome == spv.OutcomeAccept || result.Block != nil {
		t.Errorf("unconfirmed block: %+v %v", result, err)
	}
	if result, err := (spv.VerifiedState{}).VerifyAccountBlock(evidence, address, block.Height); err != nil || result.Outcome != spv.OutcomeRefused {
		t.Errorf("zero state: %+v %v", result, err)
	}
}

// producerList returns a schedule file that names one producer.
func producerList(t testing.TB, chainID uint64, producer chain.Address) []byte {
	t.Helper()
	schedule, err := verify.NewProducerSchedule(chainID, []verify.ProducerCoverage{{FromHeight: 7, ThroughHeight: 7}},
		[]verify.ProducerEntry{{Height: 7, TimestampUnix: 70, ProducingAddr: producer}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(schedule)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// All headers of the fixture have one producer.
func TestPublicKnownProducers(t *testing.T) {
	anchor, plain, headers, proofs := publicFixture(t)
	plain.Policy.RetainHeaders = 16
	address, block := acceptedSegment(t)
	proofs.Segments = []proof.AccountSegment{{Address: address, Blocks: []chain.AccountBlock{block}}}
	evidence, headerWire := wire(t, proofs), wire(t, headers)
	producer := chain.PubKeyToAddress(headers.Headers[0].PublicKey)
	stranger := producer
	stranger[3] ^= 1
	with := func(list []byte, minimum int) spv.VerifyOptions {
		opts := plain
		opts.KnownProducersJSON, opts.MinKnownProducers = list, minimum
		return opts
	}
	inclusion := func(state spv.VerifiedState) map[string]spv.Result {
		t.Helper()
		results := make(map[string]spv.Result)
		for name, check := range map[string]func() (spv.Result, error){
			"block":       func() (spv.Result, error) { return state.VerifyAccountBlock(evidence, address, block.Height) },
			"segment":     func() (spv.Result, error) { return state.VerifySegment(evidence, 0) },
			"commitment":  func() (spv.Result, error) { return state.VerifyCommitment(evidence, 0) },
			"commitments": func() (spv.Result, error) { return state.VerifyCommitments(evidence) },
		} {
			result, err := check()
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			results[name] = result
		}
		return results
	}

	known := with(producerList(t, anchor.ChainID, producer), 1)
	state := extendFixture(t, anchor, known, headerWire)
	if got, ok := state.ProducerSupport(); !ok || got != (spv.ProducerSupport{Listed: 1, Active: 1, Required: 1, ThroughHeight: 5017}) {
		t.Errorf("known producer: %+v %v", got, ok)
	}
	for name, result := range inclusion(state) {
		if result.Outcome != spv.OutcomeAccept {
			t.Errorf("known producer, %s: %+v", name, result)
		}
	}
	if result := inclusion(state)["block"]; !slices.Contains(result.TrustAssumptions, spv.TrustKnownProducers) {
		t.Errorf("the result does not name the known producers: %v", result.TrustAssumptions)
	}

	// The same headers and the same evidence, but nobody knows their producer.
	doubtful := extendFixture(t, anchor, with(producerList(t, anchor.ChainID, stranger), 1), headerWire)
	if got, ok := doubtful.ProducerSupport(); !ok || got != (spv.ProducerSupport{Listed: 1, Required: 1}) {
		t.Errorf("unknown producer: %+v %v", got, ok)
	}
	for name, result := range inclusion(doubtful) {
		if result.Outcome != spv.OutcomeRefused || result.Reason != spv.ReasonTooFewKnownProducers || result.HasTarget || result.Block != nil || len(result.Proven) != 0 {
			t.Errorf("unknown producer, %s: %+v", name, result)
		}
	}
	if got, ok := extendFixture(t, anchor, plain, headerWire).ProducerSupport(); ok || got != (spv.ProducerSupport{}) {
		t.Errorf("no known producers: %+v %v", got, ok)
	}

	// Another depth or a producer schedule does not switch the check off.
	var entries []verify.ProducerEntry
	for _, h := range headers.Headers {
		entries = append(entries, verify.ProducerEntry{Height: h.Height, TimestampUnix: h.TimestampUnix, ProducingAddr: producer})
	}
	schedule, err := verify.NewProducerSchedule(anchor.ChainID, []verify.ProducerCoverage{{FromHeight: 5001, ThroughHeight: 5017}}, entries, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	scheduled, err := json.Marshal(schedule)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*spv.VerifyOptions){
		"schedule": func(o *spv.VerifyOptions) { o.ProducerScheduleJSON = scheduled },
		"depth":    func(o *spv.VerifyOptions) { o.Policy.W = 5 },
		"both":     func(o *spv.VerifyOptions) { o.ProducerScheduleJSON, o.Policy.W = scheduled, 5 },
	} {
		accepting, refusing := known, with(producerList(t, anchor.ChainID, stranger), 1)
		change(&accepting)
		change(&refusing)
		if result := inclusion(extendFixture(t, anchor, accepting, headerWire))["block"]; result.Outcome != spv.OutcomeAccept {
			t.Errorf("%s with the known producer: %+v", name, result)
		}
		if result := inclusion(extendFixture(t, anchor, refusing, headerWire))["block"]; result.Reason != spv.ReasonTooFewKnownProducers {
			t.Errorf("%s with an unknown producer: %+v", name, result)
		}
	}

	// The pin of a state with the check does not fit options without it.
	pin, ok := state.ContextFingerprint()
	if expected, err := spv.ContextFingerprint(anchor, known); !ok || err != nil || expected != pin {
		t.Fatalf("fingerprint: %x %x %v", expected, pin, err)
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if err := state.Save(path); err != nil {
		t.Fatal(err)
	}
	for name, opts := range map[string]spv.VerifyOptions{"the same options": known, "no known producers": plain} {
		opts.ExpectedContext = &pin
		loaded, err := spv.LoadTrustedState(path, anchor, opts)
		if fits := name == "the same options"; (err == nil) != fits {
			t.Errorf("%s: %v", name, err)
		} else if fits && inclusion(loaded)["block"].Outcome != spv.OutcomeAccept {
			t.Error("the loaded state lost its support")
		}
	}

	for name, tc := range map[string]struct {
		opts spv.VerifyOptions
		want string
	}{
		"more than are listed": {with(known.KnownProducersJSON, 2), "is 2, but it must be between 1 and the 1 that are listed"},
		"a negative number":    {with(known.KnownProducersJSON, -1), "is -1, but"},
		"no number":            {with(known.KnownProducersJSON, 0), "needs MinKnownProducers"},
		// A program that drops the error of os.ReadFile passes nil.
		"no list":            {with(nil, 1), "KnownProducersJSON is empty"},
		"an empty file":      {with([]byte{}, 1), "KnownProducersJSON is empty"},
		"only an empty file": {with([]byte{}, 0), "KnownProducersJSON is empty"},
		"a changed list":     {with(bytes.Replace(known.KnownProducersJSON, []byte("70"), []byte("71"), 1), 1), "known producers"},
		"another chain":      {with(producerList(t, 1, producer), 1), "for chain 1, and this state for chain 99"},
	} {
		_, err := spv.NewVerifiedState(anchor, tc.opts)
		_, fingerprint := spv.ContextFingerprint(anchor, tc.opts)
		if err == nil || fingerprint == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, %v", name, err, fingerprint)
		}
	}
}

// os.ReadFile gives an empty slice for an empty file. That must not switch the producer
// check off. Only nil means that there is no schedule.
func TestEmptyProducerScheduleIsAnError(t *testing.T) {
	anchor, opts, headers, _ := publicFixture(t)
	opts.ProducerScheduleJSON = []byte{}
	if _, err := spv.NewVerifiedState(anchor, opts); err == nil {
		t.Error("NewVerifiedState took an empty schedule")
	}
	if _, err := spv.ContextFingerprint(anchor, opts); err == nil {
		t.Error("ContextFingerprint took an empty schedule")
	}
	opts.ExpectedContext = &[32]byte{1}
	if _, err := spv.LoadTrustedState(filepath.Join(t.TempDir(), "state.json"), anchor, opts); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("LoadTrustedState took an empty schedule: %v", err)
	}
	opts.ProducerScheduleJSON, opts.ExpectedContext = nil, nil
	extendFixture(t, anchor, opts, wire(t, headers))
}

func TestPublicBundleRefusalsErrorsAndRollback(t *testing.T) {
	anchor, opts, headers, proofs := publicFixture(t)
	state := extendFixture(t, anchor, opts, wire(t, headers))
	mixed := headers
	mixed.Commitments = proofs.Commitments
	wrongChain, wrongAnchor, stateValue := proofs, proofs, proofs
	wrongChain.ChainID++
	wrongAnchor.ClaimedGenesis[0] ^= 1
	stateValue.StateValueProofs = []proof.StateValueProof{{}}
	tooMany := fmt.Sprintf(`{"version":1,"chain_id":%d,"claimed_genesis":"%x","commitments":[%s{}]}`,
		anchor.ChainID, anchor.HeaderHash, strings.Repeat("{},", verify.DefaultMaxCommitments))
	for _, test := range []struct {
		name    string
		input   spv.HeaderBundle
		index   int
		outcome spv.Outcome
		reason  string
		badWire bool
	}{
		{"chain", wire(t, wrongChain), 0, spv.OutcomeReject, "ReasonChainIDMismatch", false},
		{"anchor", wire(t, wrongAnchor), 0, spv.OutcomeReject, "ReasonGenesisMismatch", false},
		{"state values", wire(t, stateValue), 0, spv.OutcomeRefused, "ReasonUnsupportedStateCommitment", false},
		{"decode budget", spv.HeaderBundle(tooMany), 0, spv.OutcomeRefused, "ReasonOversizedEvidence", false},
		{"negative index", wire(t, proofs), -1, spv.OutcomeRefused, "ReasonMissingEvidence", false},
		{"headers in proof", wire(t, mixed), 0, "", "", true},
		{"malformed", spv.HeaderBundle("{"), 0, "", "", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := map[string]func() (spv.Result, error){
				"VerifyCommitment":  func() (spv.Result, error) { return state.VerifyCommitment(test.input, test.index) },
				"VerifyCommitments": func() (spv.Result, error) { return state.VerifyCommitments(test.input) },
				"VerifySegment":     func() (spv.Result, error) { return state.VerifySegment(test.input, test.index) },
			}
			if test.index < 0 {
				delete(calls, "VerifyCommitments") // takes no index
			}
			for name, call := range calls {
				r, err := call()
				if (err != nil) != test.badWire || r.Outcome != test.outcome || r.Reason != test.reason || r.HasTarget || len(r.Items) != 0 {
					t.Errorf("%s: unexpected result %+v %v", name, r, err)
				}
			}
		})
	}

	// Nothing to check must never look like a passed check.
	empty, emptySegment := proofs, proofs
	empty.Commitments = nil
	emptySegment.Segments = []proof.AccountSegment{{Address: proofs.Commitments[0].Target.Address}}
	if r, err := state.VerifyCommitments(wire(t, empty)); err != nil || r.Outcome != spv.OutcomeRefused || r.Reason != "ReasonMissingEvidence" {
		t.Errorf("bundle without commitments: %+v %v", r, err)
	}
	if r, err := state.VerifySegment(wire(t, emptySegment), 0); err != nil || r.Outcome != spv.OutcomeRefused || r.Reason != "ReasonMissingEvidence" {
		t.Errorf("segment without blocks: %+v %v", r, err)
	}

	withSegment, withStateValue := headers, headers
	withSegment.Segments = emptySegment.Segments
	withStateValue.StateValueProofs = stateValue.StateValueProofs
	for name, bundle := range map[string]proof.HeaderBundle{"commitments": mixed, "segments": withSegment, "state values": withStateValue} {
		if r, unchanged, err := state.Extend(wire(t, bundle)); err == nil || r.Outcome != "" || unchanged != state {
			t.Errorf("headers with %s altered the state: %+v %v", name, r, err)
		}
	}
	legacy, err := spv.NewVerifiedState(anchor, spv.VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if r, unchanged, err := legacy.Extend(wire(t, headers)); err != nil || r.Outcome != spv.OutcomeRefused ||
		r.Reason != "ReasonProtocolProfileRequired" || unchanged != legacy {
		t.Fatalf("v2 profile refusal: %+v %v", r, err)
	}
	var zero spv.VerifiedState
	if _, err := json.Marshal(struct{ State spv.VerifiedState }{zero}); err == nil {
		t.Fatal("state encoded as JSON without its window")
	}
	if err := json.Unmarshal([]byte(`{}`), &zero); err == nil {
		t.Fatal("state decoded from JSON without verification")
	}
	if got, ok := zero.ContextFingerprint(); ok || got != [32]byte{} {
		t.Fatalf("zero state fingerprint: %x %v", got, ok)
	}
	if r, _, err := zero.Extend(nil); err != nil || r.Outcome != spv.OutcomeRefused {
		t.Fatalf("zero state result: %+v %v", r, err)
	}
}

func checkPublicContextParity(t *testing.T, anchor spv.GenesisTrustRoot, opts spv.VerifyOptions, native verify.VerifyOptions) [32]byte {
	t.Helper()
	nativeAnchor := verify.GenesisTrustRoot{ChainID: anchor.ChainID, Height: anchor.Height, HeaderHash: anchor.HeaderHash}
	core, err := verify.NewVerifiedState(nativeAnchor, native)
	if err != nil {
		t.Fatal(err)
	}
	context, err := core.VerificationContext()
	if err != nil || context.Fingerprint == nil {
		t.Fatalf("fixture context: %v", err)
	}
	pin, err := spv.ContextFingerprint(anchor, opts)
	if err != nil || pin != [32]byte(*context.Fingerprint) {
		t.Fatalf("public fingerprint %x differs from native fingerprint %x: %v", pin, *context.Fingerprint, err)
	}
	state, err := spv.NewVerifiedState(anchor, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := state.ContextFingerprint(); !ok || got != pin {
		t.Fatalf("initial state fingerprint: %x %v; want %x", got, ok, pin)
	}
	return pin
}

// A Go application reads the CLI's --genesis-config file under the same rules.
func TestParseGenesisConfigJSONMatchesCLIRules(t *testing.T) {
	const hash = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	valid := `{"chain_id":7,"height":12,"header_hash":"` + hash + `"}`
	atCap := valid + strings.Repeat(" ", verify.MaxGenesisConfigBytes-len(valid))
	inputs := []string{
		valid, " \n" + valid + "\t", strings.Replace(valid, `:"`+hash, `:"0x`+hash, 1), atCap,
		atCap + " ", "", "null", "{}", "[]", `{"chain_id":7,"height":12}`,
		strings.Replace(valid, `"height":12`, `"height":0`, 1),
		strings.Replace(valid, `"height":12`, `"height":null`, 1),
		strings.Replace(valid, hash, strings.Repeat("0", 64), 1),
		strings.Replace(valid, hash, hash[:62], 1),
		strings.Replace(valid, "chain_id", "Chain_ID", 1),
		`{"chain_id":8,` + valid[1:], `{"extra":true,` + valid[1:], valid + "{}", valid + "x",
	}
	accepted := 0
	for i, raw := range inputs {
		path := filepath.Join(t.TempDir(), "anchor.json")
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		cli, cliErr := verify.LoadGenesisFromConfig(path)
		got, err := spv.ParseGenesisConfigJSON([]byte(raw))
		want := spv.GenesisTrustRoot{ChainID: cli.ChainID, Height: cli.Height, HeaderHash: cli.HeaderHash}
		if (err == nil) != (cliErr == nil) || got != want {
			t.Fatalf("input %d: public %+v %v; CLI %+v %v", i, got, err, cli, cliErr)
		}
		if err == nil {
			accepted++
			if got.ChainID != 7 || got.Height != 12 || fmt.Sprintf("%x", got.HeaderHash) != hash {
				t.Fatalf("input %d decoded to %+v", i, got)
			}
		}
	}
	if accepted != 4 {
		t.Fatalf("accepted %d inputs, want the 4 valid spellings", accepted)
	}
}

func TestPublicContextFingerprintChecksSelectedSettings(t *testing.T) {
	anchor, _, _, _ := publicFixture(t)
	opts := spv.VerifyOptions{}
	native := verify.VerifyOptions{Policy: verify.DefaultPolicy()}
	pin := checkPublicContextParity(t, anchor, opts, native)
	opts.ExpectedContext = &pin
	if got, err := spv.ContextFingerprint(anchor, opts); err != nil || got != pin {
		t.Fatalf("matching pin: %x %v", got, err)
	}
	wrong := pin
	wrong[0] ^= 1
	opts.ExpectedContext = &wrong
	if got, err := spv.ContextFingerprint(anchor, opts); !errors.Is(err, verify.ErrContextFingerprintMismatch) || got != [32]byte{} {
		t.Fatalf("wrong pin: %x %v", got, err)
	}
	opts = spv.VerifyOptions{Policy: spv.Policy{W: 3, RetainHeaders: 16}}
	native.Policy.W, native.Policy.RetainHeaders = 3, 16
	if got := checkPublicContextParity(t, anchor, opts, native); got == pin {
		t.Fatal("changed window policy did not change the fingerprint")
	}
	for _, invalid := range []spv.VerifyOptions{
		{Policy: spv.Policy{RetainHeaders: 1}},
		{ProtocolProfileJSON: []byte("{")},
		{ProtocolProfileJSON: []byte{}},
		{ProducerScheduleJSON: []byte("{")},
	} {
		if got, err := spv.ContextFingerprint(anchor, invalid); err == nil || got != [32]byte{} {
			t.Fatalf("invalid settings returned a fingerprint: %x %v", got, err)
		}
	}
}

// An unusable trust input must never leave a state that ignores it.
func TestPublicStateRefusesUnusableTrustInputs(t *testing.T) {
	anchor, opts, _, _ := publicFixture(t)
	otherAnchor := anchor
	otherAnchor.HeaderHash[0] ^= 1
	for _, test := range []struct {
		name   string
		anchor spv.GenesisTrustRoot
		opts   spv.VerifyOptions
	}{
		{"zero anchor", spv.GenesisTrustRoot{}, spv.VerifyOptions{}},
		{"K not above W", anchor, spv.VerifyOptions{Policy: spv.Policy{RetainHeaders: 6}}},
		{"empty profile", anchor, spv.VerifyOptions{ProtocolProfileJSON: []byte{}}},
		{"malformed profile", anchor, spv.VerifyOptions{ProtocolProfileJSON: []byte("{")}},
		{"profile without fields", anchor, spv.VerifyOptions{ProtocolProfileJSON: []byte("{}")}},
		{"too long profile", anchor, spv.VerifyOptions{ProtocolProfileJSON: append(bytes.Repeat([]byte(" "), 16<<10), opts.ProtocolProfileJSON...)}},
		{"profile of another anchor", otherAnchor, opts},
		{"malformed schedule", anchor, spv.VerifyOptions{ProducerScheduleJSON: []byte("{")}},
		{"schedule without fields", anchor, spv.VerifyOptions{ProducerScheduleJSON: []byte("{}")}},
	} {
		if state, err := spv.NewVerifiedState(test.anchor, test.opts); err == nil || state != (spv.VerifiedState{}) {
			t.Errorf("%s: %v", test.name, err)
		}
	}
}

func TestPublicResumeRequiresContextAndExistingState(t *testing.T) {
	anchor, opts, headers, proofs := publicFixture(t)
	var profile verify.ProtocolProfile
	if err := json.Unmarshal(opts.ProtocolProfileJSON, &profile); err != nil {
		t.Fatal(err)
	}
	policy := verify.DefaultPolicy()
	policy.ProtocolProfile = &profile
	pin := checkPublicContextParity(t, anchor, opts, verify.VerifyOptions{Policy: policy})
	opts.ExpectedContext = &pin
	state := extendFixture(t, anchor, opts, wire(t, headers))

	path := filepath.Join(t.TempDir(), "checkpoint.json")
	if _, err := spv.LoadTrustedState(path, anchor, opts); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected missing checkpoint error, got %v", err)
	}
	if err := state.Save(path); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	wrong := pin
	wrong[0] ^= 1
	for _, candidate := range []*[32]byte{nil, new([32]byte), &wrong} {
		bad := opts
		bad.ExpectedContext = candidate
		if _, err := spv.LoadTrustedState(path, anchor, bad); err == nil {
			t.Fatal("loaded without the pinned settings")
		}
	}
	changedPolicy := opts
	changedPolicy.Policy.RetainHeaders = 16
	if _, err := spv.LoadTrustedState(path, anchor, changedPolicy); !errors.Is(err, verify.ErrContextFingerprintMismatch) {
		t.Fatalf("changed policy did not invalidate the pin: %v", err)
	}
	resumed, err := spv.LoadTrustedState(path, anchor, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := state.ContextFingerprint(); !ok || got != pin {
		t.Fatalf("extended state fingerprint: %x %v; want %x", got, ok, pin)
	}
	if got, ok := resumed.ContextFingerprint(); !ok || got != pin {
		t.Fatalf("resumed state fingerprint: %x %v; want %x", got, ok, pin)
	}
	result, err := resumed.VerifyCommitment(wire(t, proofs), 0)
	if err != nil || result.Outcome != spv.OutcomeAccept || !slices.Contains(result.TrustAssumptions, spv.TrustPersistedState) {
		t.Fatalf("trusted resume: %+v %v", result, err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, saved) {
		t.Fatal("read-only verification modified the checkpoint")
	}
}

func TestPublicScheduleIsRequiredWhenSupplied(t *testing.T) {
	anchor, opts, headers, proofs := publicFixture(t)
	var entries []verify.ProducerEntry
	for _, h := range headers.Headers {
		entries = append(entries, verify.ProducerEntry{
			Height: h.Height, TimestampUnix: h.TimestampUnix, ProducingAddr: chain.PubKeyToAddress(h.PublicKey),
		})
	}
	coverage := []verify.ProducerCoverage{{FromHeight: 5001, ThroughHeight: 5017}}
	schedule, err := verify.NewProducerSchedule(anchor.ChainID, coverage, entries, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	opts.ProducerScheduleJSON, err = json.Marshal(schedule)
	if err != nil {
		t.Fatal(err)
	}
	var profile verify.ProtocolProfile
	if err := json.Unmarshal(opts.ProtocolProfileJSON, &profile); err != nil {
		t.Fatal(err)
	}
	policy := verify.DefaultPolicy()
	policy.ProtocolProfile = &profile
	native := verify.VerifyOptions{Policy: policy, ProducerAuth: verify.ProducerAuthOptions{
		Mode: verify.ProducerAuthRequired, Authorizer: verify.NewScheduleAuthorizer(schedule),
	}}
	checkPublicContextParity(t, anchor, opts, native)
	state := extendFixture(t, anchor, opts, wire(t, headers))
	result, err := state.VerifyCommitment(wire(t, proofs), 0)
	if err != nil || result.Outcome != spv.OutcomeAccept || !slices.Contains(result.TrustAssumptions, spv.TrustExternalProducerSchedule) {
		t.Fatalf("schedule boundary: %+v %v", result, err)
	}
	entries[0].ProducingAddr = entries[1].ProducingAddr
	entries[0].ProducingAddr[1] ^= 1
	schedule, err = verify.NewProducerSchedule(anchor.ChainID, coverage, entries, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	opts.ProducerScheduleJSON, err = json.Marshal(schedule)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := spv.NewVerifiedState(anchor, opts)
	if err != nil {
		t.Fatal(err)
	}
	if r, unchanged, err := initial.Extend(wire(t, headers)); err != nil || r.Outcome != spv.OutcomeReject ||
		r.Reason != "ReasonUnauthorizedProducer" || unchanged != initial {
		t.Fatalf("wrong producer: %+v %v", r, err)
	}
}

// FuzzPublicBundleInputs drives every bundle method of the public API with
// arbitrary bytes and indexes against a state extended from the fixture.
// HeaderBundle is the consumer's raw input, so this covers decoding, limits,
// index handling and result aggregation above the internal parsers.
func FuzzPublicBundleInputs(f *testing.F) {
	anchor, opts, headers, proofs := publicFixture(f)
	headerWire, proofWire := wire(f, headers), wire(f, proofs)
	state := extendFixture(f, anchor, opts, headerWire)
	// An accepted segment lets mutations reach the verified block fields.
	address, block := acceptedSegment(f)
	proofs.Segments = []proof.AccountSegment{{Address: address, Blocks: []chain.AccountBlock{block}}}
	segmentWire := wire(f, proofs)
	if result, err := state.VerifySegment(segmentWire, 0); err != nil || result.Outcome != spv.OutcomeAccept {
		f.Fatalf("segment seed is not accepted: %+v %v", result, err)
	}
	tipHeight, tipHash, ok := state.Tip()
	if !ok {
		f.Fatal("fixture state has no tip")
	}
	// Nobody knows the producer of these headers, so no input can make a block count.
	opts.KnownProducersJSON, opts.MinKnownProducers = producerList(f, anchor.ChainID, chain.Address{1}), 1
	doubtful := extendFixture(f, anchor, opts, headerWire)
	for _, seed := range []struct {
		data  []byte
		index int
	}{
		{headerWire, 0}, {proofWire, 0}, {proofWire, 1}, {proofWire, -1}, {segmentWire, 0},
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
		result, err = state.VerifyAccountBlock(data, address, block.Height)
		checkPublicResult(t, "account block", result, err)
		if result.HasTarget && (result.TargetAddress != address || result.TargetHeight != block.Height || result.TargetHash != block.BlockHash) {
			t.Fatalf("another block was accepted: %+v", result)
		}
		for _, check := range []func() (spv.Result, error){
			func() (spv.Result, error) { return doubtful.VerifyCommitment(data, index) },
			func() (spv.Result, error) { return doubtful.VerifyCommitments(data) },
			func() (spv.Result, error) { return doubtful.VerifySegment(data, index) },
			func() (spv.Result, error) { return doubtful.VerifyAccountBlock(data, address, block.Height) },
		} {
			result, err := check()
			checkPublicResult(t, "without support", result, err)
			if err == nil && (result.Outcome == spv.OutcomeAccept || result.HasTarget) {
				t.Fatalf("accepted without support: %+v", result)
			}
		}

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
	if result.Reason == "" || slices.Contains(spv.UnreturnedReasons, result.Reason) || result.HasTarget && result.Outcome != spv.OutcomeAccept {
		t.Fatalf("%s: inconsistent decision: %+v", method, result)
	}
	// Only an accepted account block carries fields, and always a valid amount.
	accountBlock := method == "segment item" || method == "account block"
	if result.Block != nil && (!accountBlock || !result.HasTarget) ||
		accountBlock && result.HasTarget && (result.Block == nil || result.Block.Amount == nil || result.Block.Amount.Sign() < 0) {
		t.Fatalf("%s: block fields do not match the decision: %+v", method, result)
	}
	for _, guarantee := range result.Proven {
		if slices.Contains(result.NotProven, guarantee) {
			t.Fatalf("%s: %s is both proven and not proven", method, guarantee)
		}
	}
}
