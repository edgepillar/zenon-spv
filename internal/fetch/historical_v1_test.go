// SPDX-License-Identifier: MIT

package fetch

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/edgepillar/zenon-spv"
	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/proof"
)

func TestHistoricalMainnetV1Inclusion(t *testing.T) {
	const (
		anchorHeight     = 74631
		confirmingHeight = 74650
		tipHeight        = 74656
		anchorHash       = "fe4661262b11cb44ba148bbdfbe4928eb719007960520f76293c988d729beab4"
		confirmingHash   = "0a486c1237e0c6ea7fc3b5c691999687f3595e2a1cd083b74c0c45f1fb58a585"
		targetHash       = "01e4877c8273f16a9ad21a1e28a96a88e142d59aec0ac9a46a312c0301cda50c"
		verificationPin  = "a3e213724950a301257ceee417349f753bc3b26d5a353287944a5c7cf0b845c5"
	)
	// The previously recorded account block supplied these selections. Treat
	// its acknowledged checkpoint as a configured input for this replay.
	read := func(name string, dst any) {
		t.Helper()
		raw, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatal(err)
		}
	}
	var account struct{ Result rpcAccountBlockList }
	read("mainnet_account_block.json", &account)
	if len(account.Result.List) != 1 {
		t.Fatal("expected one historical account block")
	}
	block, err := convertAndVerifyAccountBlock(account.Result.List[0])
	if err != nil {
		t.Fatal(err)
	}
	target := block.AccountHeader()
	if block.Height != 1 || hashHex(target.Hash) != targetHash ||
		block.MomentumAcknowledged.Height != anchorHeight || hashHex(block.MomentumAcknowledged.Hash) != anchorHash {
		t.Fatal("account fixture differs from the historical selection")
	}

	var capture struct{ Result rpcMomentumList }
	read("mainnet_v1_momentums.json", &capture)
	if len(capture.Result.List) != tipHeight-anchorHeight {
		t.Fatal("historical momentum range is incomplete")
	}
	headers := make([]chain.Header, len(capture.Result.List))
	var commitment proof.CommitmentEvidence
	for i, row := range capture.Result.List {
		detail, err := convertAndVerifyDetailed(row)
		if err != nil {
			t.Fatalf("momentum %d: %v", row.Height, err)
		}
		if detail.Header.Version != 1 || detail.Header.ChainIdentifier != 1 ||
			detail.Header.Height != uint64(anchorHeight+1+i) {
			t.Fatalf("unexpected version, network or height at momentum %d", row.Height)
		}
		headers[i] = detail.Header
		if row.Height != confirmingHeight {
			continue
		}
		if hashHex(detail.Header.HeaderHash) != confirmingHash ||
			len(detail.Content) != 1 || detail.Content[0] != target {
			t.Fatal("confirming momentum differs from the historical selection")
		}
		commitment = proof.CommitmentEvidence{
			Height: confirmingHeight,
			Target: target,
			Flat:   &proof.FlatContentEvidence{SortedHeaders: detail.Content},
		}
	}

	pin, err := decodeHex32(verificationPin)
	if err != nil {
		t.Fatal(err)
	}
	context := [32]byte(pin)
	anchor := spv.GenesisTrustRoot{ChainID: 1, Height: anchorHeight, HeaderHash: block.MomentumAcknowledged.Hash}
	initial, err := spv.NewVerifiedState(anchor, spv.VerifyOptions{
		Policy: spv.Policy{W: 6, RetainHeaders: 32},
		ProtocolProfileJSON: []byte(`{
			"version": 1,
			"anchor": {"chain_id": 1, "height": 74631, "header_hash": "` + anchorHash + `"},
			"valid_through": 74656,
			"v2_from_height": 0,
			"source": "Historical account fixture replay with an explicitly selected v1-only window"
		}`),
		ExpectedContext: &context,
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle := proof.HeaderBundle{Version: proof.WireVersion, ChainID: 1, ClaimedGenesis: block.MomentumAcknowledged.Hash}
	encoded := func(bundle proof.HeaderBundle) spv.HeaderBundle {
		t.Helper()
		raw, err := json.Marshal(bundle)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	proofs := bundle
	proofs.Headers = []chain.Header{}
	proofs.Commitments = []proof.CommitmentEvidence{commitment}
	proofs.Segments = []proof.AccountSegment{{Address: target.Address, Blocks: []chain.AccountBlock{block}}}
	proofBytes := encoded(proofs)
	bundle.Headers = headers[:len(headers)-1]
	result, shallow, err := initial.Extend(encoded(bundle))
	if err != nil || result.Outcome != spv.OutcomeAccept {
		t.Fatalf("shallow header window: %+v %v", result, err)
	}
	refused, err := shallow.VerifySegment(proofBytes, 0)
	if err != nil || refused.Outcome != spv.OutcomeRefused || len(refused.Items) != 1 ||
		refused.Items[0].Reason != "ReasonInsufficientFinality" || refused.Items[0].HasTarget ||
		len(refused.Items[0].Proven) != 0 {
		t.Fatalf("five successors: %+v %v", refused, err)
	}

	bundle.Headers = headers[len(headers)-1:]
	result, ready, err := shallow.Extend(encoded(bundle))
	if err != nil || result.Outcome != spv.OutcomeAccept {
		t.Fatalf("advance by sixth successor: %+v %v", result, err)
	}
	if height, _, ok := shallow.Tip(); !ok || height != tipHeight-1 {
		t.Fatal("extension changed the shallow handle")
	}
	accepted, err := ready.VerifySegment(proofBytes, 0)
	if err != nil || accepted.Outcome != spv.OutcomeAccept || len(accepted.Items) != 1 {
		t.Fatalf("six successors: %+v %v", accepted, err)
	}
	item := accepted.Items[0]
	if !item.HasTarget || item.TargetAddress != target.Address || item.TargetHeight != target.Height ||
		item.TargetHash != target.Hash || item.MomentumHeight != confirmingHeight ||
		hashHex(item.MomentumHash) != confirmingHash ||
		!slices.Equal(item.Proven, []spv.Guarantee{spv.GuaranteeContentInclusion, spv.GuaranteeSignatureAuthenticity}) {
		t.Fatalf("historical inclusion identity or guarantees: %+v", item)
	}
}
