// SPDX-License-Identifier: MIT

package main

import (
	"fmt"

	"github.com/edgepillar/zenon-spv"
	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

// acceptedBlock has the fields of an account block that verify-segment accepted. The
// verifier calculated the hash of the block from them. Addresses and token standards have
// the text form that wallets and nodes use.
type acceptedBlock struct {
	Address       string     `json:"address"`
	Height        uint64     `json:"height"`
	Hash          chain.Hash `json:"hash"`
	BlockType     uint64     `json:"block_type"`
	ToAddress     string     `json:"to_address"`
	TokenStandard string     `json:"token_standard"`
	Amount        string     `json:"amount"` // many JSON readers round a large number
	FromBlockHash chain.Hash `json:"from_block_hash"`
	DataHash      chain.Hash `json:"data_hash"`
}

// confirmingMomentum is the momentum in which the verifier found the block.
type confirmingMomentum struct {
	Hash          chain.Hash `json:"hash"`
	Height        uint64     `json:"height"`
	TimestampUnix uint64     `json:"timestamp_unix"`
}

// showBlock adds an accepted block to its result. The result must be the last one.
func (o *verificationOutput) showBlock(state verify.VerifiedState, b chain.AccountBlock, r verify.Result) {
	confirmed, ok := r.Commitment()
	if !ok {
		return
	}
	header, _ := state.HeaderAtHeight(confirmed.Height)
	amount := "0" // a missing amount is hashed as zero
	if b.Amount != nil {
		amount = b.Amount.String()
	}
	block := acceptedBlock{
		Address: spv.FormatAddress(b.Address), Height: b.Height, Hash: b.BlockHash, BlockType: b.BlockType,
		ToAddress: spv.FormatAddress(b.ToAddress), TokenStandard: spv.FormatTokenStandard(b.TokenStandard),
		Amount: amount, FromBlockHash: b.FromBlockHash, DataHash: b.DataHash,
	}
	momentum := confirmingMomentum{Hash: confirmed.Hash, Height: confirmed.Height, TimestampUnix: header.TimestampUnix}
	if o.json {
		row := &o.report.Results[len(o.report.Results)-1]
		row.Block, row.Momentum = &block, &momentum
		return
	}
	// A textReport remembers a failed write.
	_, _ = fmt.Fprintf(o.text, `block:
  address: %s
  height: %d
  hash: %x
  block_type: %d
  to_address: %s
  token_standard: %s
  amount: %s
  from_block_hash: %x
  data_hash: %x
momentum: %s
`, block.Address, block.Height, block.Hash, block.BlockType, block.ToAddress, block.TokenStandard, block.Amount,
		block.FromBlockHash, block.DataHash, momentumText(momentum.Height, momentum.Hash, momentum.TimestampUnix))
}
