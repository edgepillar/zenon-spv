package spv_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/edgepillar/zenon-spv"
	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/proof"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("examples", "verify-bundle", "testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func publicFixture(t *testing.T) (spv.GenesisTrustRoot, spv.VerifyOptions, proof.HeaderBundle, proof.HeaderBundle) {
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

func wire(t *testing.T, bundle proof.HeaderBundle) spv.HeaderBundle {
	t.Helper()
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func extendFixture(t *testing.T, anchor spv.GenesisTrustRoot, opts spv.VerifyOptions, headers spv.HeaderBundle) spv.VerifiedState {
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
		!slices.Equal(result.Proven, []spv.Guarantee{"CONTENT_INCLUSION"}) ||
		!slices.Contains(result.TrustAssumptions, "TRUST_EXTERNAL_PROTOCOL_PROFILE") {
		t.Fatalf("accepted inclusion: %+v %v", result, err)
	}
	if hash, ok := next.HeaderAtHeight(5011); !ok || hash != result.MomentumHash {
		t.Fatal("inclusion did not identify the retained momentum")
	}
	result.Proven[0] = "caller mutation"
	again, err := next.VerifyCommitment(wire(t, proofs), 0)
	if err != nil || !slices.Equal(again.Proven, []spv.Guarantee{"CONTENT_INCLUSION"}) {
		t.Fatal("caller modified subsequent results")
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
	proofs.Segments = []proof.AccountSegment{{Address: segment.Address, Blocks: []chain.AccountBlock{segment.Vectors[2].Block}}}
	result, err := state.VerifySegment(wire(t, proofs), 0)
	if err != nil || result.Outcome != spv.OutcomeAccept || len(result.Items) != 1 || result.HasTarget {
		t.Fatalf("segment: %+v %v", result, err)
	}
	item := result.Items[0]
	if !item.HasTarget || item.MomentumHeight != accepted.Height || item.MomentumHash != headers.Headers[10].HeaderHash ||
		item.TargetHash != accepted.Target.Hash || !slices.Contains(item.Proven, "SIGNATURE_AUTHENTICITY") {
		t.Fatalf("segment selected the wrong candidate: %+v", item)
	}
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
			r, err := state.VerifyCommitment(test.input, test.index)
			if (err != nil) != test.badWire || r.Outcome != test.outcome || r.Reason != test.reason || r.HasTarget {
				t.Fatalf("unexpected result %+v %v", r, err)
			}
		})
	}
	if r, unchanged, err := state.Extend(wire(t, mixed)); err == nil || r.Outcome != "" || unchanged != state {
		t.Fatal("mixed bundle altered the state")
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
	if r, _, err := zero.Extend(nil); err != nil || r.Outcome != spv.OutcomeRefused {
		t.Fatalf("zero state result: %+v %v", r, err)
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
	core, err := verify.NewVerifiedState(profile.Anchor, verify.VerifyOptions{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	context, err := core.VerificationContext()
	if err != nil || context.Fingerprint == nil {
		t.Fatalf("fixture context: %v", err)
	}
	pin := [32]byte(*context.Fingerprint)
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
	result, err := resumed.VerifyCommitment(wire(t, proofs), 0)
	if err != nil || result.Outcome != spv.OutcomeAccept || !slices.Contains(result.TrustAssumptions, "TRUST_PERSISTED_STATE") {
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
	state := extendFixture(t, anchor, opts, wire(t, headers))
	result, err := state.VerifyCommitment(wire(t, proofs), 0)
	if err != nil || result.Outcome != spv.OutcomeAccept || !slices.Contains(result.TrustAssumptions, "TRUST_EXTERNAL_PRODUCER_SCHEDULE") {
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
