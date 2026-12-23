// SPDX-License-Identifier: MIT

package spv_test

import (
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/edgepillar/zenon-spv"
)

// A service checks a payment to its own address. It selects the anchor, the settings
// and the expected payment itself. Only the two bundles come from others, for example
// from nodes through fetch-bundle.
func ExampleVerifiedState_VerifyAccountBlock() {
	read := func(name string) []byte {
		raw, err := os.ReadFile(filepath.Join("examples", "verify-bundle", "testdata", name))
		if err != nil {
			log.Fatal(err)
		}
		return raw
	}
	anchor, err := spv.ParseGenesisConfigJSON([]byte(`{"chain_id": 99, "height": 5000,
		"header_hash": "a3666be365c3c14efa2adc6631c73a0321e31517f380847a0d4c54f01989abaa"}`))
	if err != nil {
		log.Fatal(err)
	}
	payer, err := spv.ParseAddress("z1qp84wszupnp94ewjlmhk5fhyuzhzd4f4t6fkyy")
	if err != nil {
		log.Fatal(err)
	}
	me, err := spv.ParseAddress("z1qxemdeddedxpyllarxxxxxxxxxxxxxxxsy3fmg")
	if err != nil {
		log.Fatal(err)
	}
	znn, err := spv.ParseTokenStandard("zts1znnxxxxxxxxxxxxx9z4ulx")
	if err != nil {
		log.Fatal(err)
	}
	price := big.NewInt(3000) // in base units

	state, err := spv.NewVerifiedState(anchor, spv.VerifyOptions{
		Policy:              spv.Policy{RetainHeaders: 4096}, // otherwise only one momentum can be checked
		ProtocolProfileJSON: read("profile.json"),            // only for a network with version 2 momentums
		// Without known producers, the nodes that supply the headers could make them up.
		KnownProducersJSON: read("known-producers.json"),
		MinKnownProducers:  1, // this recorded network has one producer; use 10 on mainnet
	})
	if err != nil {
		log.Fatal(err)
	}
	result, state, err := state.Extend(read("headers.json"))
	if err != nil {
		log.Fatal(err)
	}
	if result.Outcome != spv.OutcomeAccept {
		log.Fatalf("headers: %s %s: %s", result.Outcome, result.Reason, result.Message)
	}

	// The payer's address and the height name the block. Valid evidence for another
	// block is refused.
	result, err = state.VerifyAccountBlock(read("payment.json"), payer, 3)
	if err != nil {
		log.Fatal(err)
	}
	if result.Outcome != spv.OutcomeAccept {
		// ReasonInsufficientFinality and ReasonTooFewKnownProducers usually mean that it is too early.
		log.Fatalf("payment: %s %s: %s", result.Outcome, result.Reason, result.Message)
	}
	payment := result.Block
	if payment.BlockType != spv.BlockTypeUserSend || payment.ToAddress != me ||
		payment.TokenStandard != znn || payment.Amount.Cmp(price) < 0 {
		log.Fatal("this block is not the expected payment")
	}
	paidAt, _ := state.TimeAtHeight(result.MomentumHeight)
	fmt.Printf("%s base units of ZNN from %s, confirmed by momentum %d at %s\n",
		payment.Amount, spv.FormatAddress(result.TargetAddress), result.MomentumHeight, paidAt.Format(time.DateTime))
	// Output: 3000 base units of ZNN from z1qp84wszupnp94ewjlmhk5fhyuzhzd4f4t6fkyy, confirmed by momentum 5011 at 2023-11-14 22:15:00
}
