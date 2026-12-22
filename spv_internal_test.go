// SPDX-License-Identifier: MIT

package spv

import (
	"math/big"
	"testing"

	"github.com/edgepillar/zenon-spv/internal/chain"
)

// verifiedBlock reports every hashed payment field, a nil amount as the zero
// it hashes as, and an amount the caller cannot change through the input.
func TestVerifiedBlockCopiesHashedFields(t *testing.T) {
	block := chain.AccountBlock{
		BlockType: chain.BlockTypeUserReceive, ToAddress: chain.Address{1, 2}, Amount: big.NewInt(7),
		TokenStandard: chain.TokenStandard{3}, FromBlockHash: chain.Hash{4}, DataHash: chain.Hash{5},
	}
	got := verifiedBlock(block)
	want := AccountBlock{
		BlockType: BlockTypeUserReceive, ToAddress: [20]byte{1, 2}, TokenStandard: [10]byte{3},
		FromBlockHash: [32]byte{4}, DataHash: [32]byte{5},
	}
	if got.BlockType != want.BlockType || got.ToAddress != want.ToAddress || got.TokenStandard != want.TokenStandard ||
		got.FromBlockHash != want.FromBlockHash || got.DataHash != want.DataHash || got.Amount.Cmp(big.NewInt(7)) != 0 {
		t.Fatalf("verified block %+v; want %+v with amount 7", got, want)
	}
	block.Amount.SetInt64(-1)
	if got.Amount.Cmp(big.NewInt(7)) != 0 {
		t.Fatal("reported amount aliases the decoded block")
	}

	block.Amount = nil
	if zero := verifiedBlock(block); zero.Amount == nil || zero.Amount.Sign() != 0 {
		t.Fatalf("nil amount reported as %v; it hashes as zero", zero.Amount)
	}
	hashed, explicit := block, block
	explicit.Amount = new(big.Int)
	if hashed.ComputeHash() != explicit.ComputeHash() {
		t.Fatal("a nil amount no longer hashes as zero")
	}
}

// The top level repeats the first of the worst items.
func TestAggregateReportsFirstWorstItem(t *testing.T) {
	item := func(outcome Outcome, reason string) Result { return Result{Outcome: outcome, Reason: reason} }
	accept := item(OutcomeAccept, "ReasonOK")
	for _, tc := range []struct {
		items   []Result
		outcome Outcome
		reason  string
	}{
		{[]Result{accept, accept}, OutcomeAccept, "ReasonOK"},
		{[]Result{accept, item(OutcomeRefused, "first"), accept, item(OutcomeRefused, "second")}, OutcomeRefused, "first"},
		{[]Result{item(OutcomeRefused, "refused"), item(OutcomeReject, "first"), item(OutcomeReject, "second")}, OutcomeReject, "first"},
		{[]Result{item(OutcomeReject, "first"), item(OutcomeRefused, "refused"), accept}, OutcomeReject, "first"},
	} {
		if got := aggregate(tc.items); got.Outcome != tc.outcome || got.Reason != tc.reason || len(got.Items) != len(tc.items) {
			t.Errorf("items %v: got %s %s", tc.items, got.Outcome, got.Reason)
		}
	}
}
