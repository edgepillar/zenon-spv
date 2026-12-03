// SPDX-License-Identifier: MIT

// The example verifies a recorded mixed-version fixture without network access.
package main

import (
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"github.com/edgepillar/zenon-spv"
)

//go:embed testdata/headers.json
var headers []byte

//go:embed testdata/proofs.json
var proofs []byte

//go:embed testdata/profile.json
var profile []byte

func main() {
	result, err := verifyFixture(headers, proofs, profile)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("%s account block %x/%d/%x at momentum %d/%x\n",
		result.Outcome, result.TargetAddress, result.TargetHeight, result.TargetHash,
		result.MomentumHeight, result.MomentumHash)
}

func verifyFixture(headerBytes, proofBytes, profileBytes []byte) (spv.Result, error) {
	// The consumer selects the anchor, settings pin, and expected result
	// independently of the received evidence. The settings pin covers the
	// reviewed profile rules and default native policy for this fixture.
	const (
		anchorHash     = "a3666be365c3c14efa2adc6631c73a0321e31517f380847a0d4c54f01989abaa"
		contextPin     = "90d42c47a87028887d1f1269b5abdeaa4665619194bb2f5f44ca91a6acb7372b"
		accountAddress = "004f57405c0cc25ae5d2feef6a26e4e0ae26d535"
		accountHash    = "b00b23462221ce7442d7c7191465cbe23910b3b77d0a6a309263cc3f0fd6b970"
		momentumHash   = "9fc77fb1627188e9953df2a34845cdada8cd13f11ef22c448c3abb0cded76b8f"
	)
	anchor := spv.GenesisTrustRoot{ChainID: 99, Height: 5000}
	if _, err := hex.Decode(anchor.HeaderHash[:], []byte(anchorHash)); err != nil {
		return spv.Result{}, err
	}
	var expectedContext [32]byte
	if _, err := hex.Decode(expectedContext[:], []byte(contextPin)); err != nil {
		return spv.Result{}, err
	}

	initial, err := spv.NewVerifiedState(anchor, spv.VerifyOptions{
		ProtocolProfileJSON: profileBytes,
		ExpectedContext:     &expectedContext,
	})
	if err != nil {
		return spv.Result{}, err
	}
	extension, state, err := initial.Extend(headerBytes)
	if err != nil {
		return spv.Result{}, err
	}
	if extension.Outcome != spv.OutcomeAccept {
		return spv.Result{}, fmt.Errorf("headers: %s %s", extension.Outcome, extension.Reason)
	}
	if actual, ok := state.ContextFingerprint(); !ok || actual != expectedContext {
		return spv.Result{}, errors.New("verified state context differs from the independently selected settings")
	}

	result, err := state.VerifyCommitment(proofBytes, 0)
	if err != nil {
		return spv.Result{}, err
	}
	if result.Outcome != spv.OutcomeAccept {
		return spv.Result{}, fmt.Errorf("commitment: %s %s", result.Outcome, result.Reason)
	}
	if !result.HasTarget || result.TargetHeight != 3 || result.MomentumHeight != 5011 ||
		hex.EncodeToString(result.TargetAddress[:]) != accountAddress ||
		hex.EncodeToString(result.TargetHash[:]) != accountHash ||
		hex.EncodeToString(result.MomentumHash[:]) != momentumHash {
		return spv.Result{}, errors.New("verified inclusion differs from the independently selected result")
	}
	return result, nil
}
