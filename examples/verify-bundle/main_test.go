// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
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

func TestVerifyFixturePinsProfileRules(t *testing.T) {
	// Both profile coverage limits include all the supplied headers.
	changed := bytes.ReplaceAll(profile, []byte(`"valid_through": 5019`), []byte(`"valid_through": 5020`))
	if bytes.Equal(changed, profile) {
		t.Fatal("fixture no longer contains the reviewed coverage limit")
	}
	if _, err := verifyFixture(headers, proofs, changed); err == nil ||
		!strings.Contains(err.Error(), "context fingerprint does not match") {
		t.Fatalf("expected context mismatch for different coverage, got %v", err)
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
