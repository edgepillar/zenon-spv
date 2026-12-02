// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/edgepillar/zenon-spv"
)

func TestVerifyFixture(t *testing.T) {
	result, err := verifyFixture(headers, proofs, profile)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != spv.OutcomeAccept || !slices.Contains(result.Proven, spv.GuaranteeContentInclusion) {
		t.Fatalf("unexpected result %+v", result)
	}
}

func TestVerifyFixtureRequiresExpectedTarget(t *testing.T) {
	// Substitute another valid member of the same authenticated list.
	var bundle struct {
		Version        uint32 `json:"version"`
		ChainID        uint64 `json:"chain_id"`
		ClaimedGenesis string `json:"claimed_genesis"`
		Commitments    []struct {
			Height uint64          `json:"height"`
			Target json.RawMessage `json:"target"`
			Flat   struct {
				Members []json.RawMessage `json:"sorted_headers"`
			} `json:"flat"`
		} `json:"commitments"`
	}
	if err := json.Unmarshal(proofs, &bundle); err != nil {
		t.Fatal(err)
	}
	bundle.Commitments[0].Target = bundle.Commitments[0].Flat.Members[1]
	replaced, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	_, err = verifyFixture(headers, replaced, profile)
	if err == nil || !strings.Contains(err.Error(), "independently selected result") {
		t.Fatalf("unexpected error %v", err)
	}
}
