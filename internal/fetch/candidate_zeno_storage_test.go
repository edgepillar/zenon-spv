// SPDX-License-Identifier: MIT

package fetch

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/proof"
)

func TestCandidateZenoStorageWitnessDecodeLimits(t *testing.T) {
	selection := CandidateZenoStorageSelection{DomainID: 1, BatchID: 9, Path: chain.Hash{1}}
	root := chain.Hash{2}
	// The codec examines bounded encoding and identity. Proof folding belongs
	// to the verifier. An envelope that fits the codec caps grants no claim.
	raw := []byte(fmt.Sprintf(`{"domainId":1,"batchId":9,"postStateRoot":"%x","verified":false,"proofs":[{"path":"%x","present":true,"value":"00ff","proof":"%s"}]}`,
		root[:], selection.Path[:], strings.Repeat("00", 100)))
	limits := proof.CandidateSMTLimits{MaxProofBytes: 100, MaxValueBytes: 2}
	witness, err := DecodeCandidateZenoStorageWitnessWithLimits(raw, selection, &root, limits)
	if err != nil || witness.Root != root || witness.CandidateZenoStorageSelection != selection || !witness.Present ||
		len(witness.Value) != 2 || len(witness.Proof) != 100 {
		t.Fatalf("inclusive profile cap did not decode: %+v %v", witness, err)
	}
	for _, bounded := range []proof.CandidateSMTLimits{
		{MaxProofBytes: 99, MaxValueBytes: 2},
		{MaxProofBytes: 100, MaxValueBytes: 1},
		{},
	} {
		got, err := DecodeCandidateZenoStorageWitnessWithLimits(raw, selection, &root, bounded)
		if !errors.Is(err, ErrCandidateZenoStorageInvalid) || got.Value != nil || got.Proof != nil {
			t.Fatalf("over-budget witness was retained: %+v %v", got, err)
		}
	}
}
