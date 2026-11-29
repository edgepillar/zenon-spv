package verify

import (
	"errors"

	"github.com/edgepillar/zenon-spv/internal/proof"
)

// BundleDecodeLimits applies this policy before evidence reaches evaluation.
func (policy Policy) BundleDecodeLimits() proof.DecodeLimits {
	return proof.DecodeLimits{
		MaxHeaders: policy.MaxHeaders, MaxCommitments: policy.MaxCommitments,
		MaxSegments: policy.MaxSegments, MaxStateValueProofs: policy.MaxStateValueProofs,
		MaxFlatEvidenceMembers: policy.MaxFlatEvidenceMembers, MaxTotalFlatEvidenceMembers: policy.MaxTotalFlatEvidenceMembers,
		MaxSegmentBlocks: policy.MaxSegmentBlocks, MaxTotalSegmentBlocks: policy.MaxTotalSegmentBlocks,
		MaxAccountAmountBytes: proof.DefaultMaxAccountAmountBytes,
		MaxStateProofNodes:    policy.MaxStateProofNodes, MaxStateProofBytes: policy.MaxStateProofBytes,
	}
}

// BundleLoadLimitReason identifies bounded decoding refusals. Other load or
// parsing failures remain errors.
func BundleLoadLimitReason(err error) (ReasonCode, bool) {
	if errors.Is(err, proof.ErrBundleTooLarge) {
		return ReasonOversizedBundle, true
	}
	var size *proof.BundleByteLimitError
	if errors.As(err, &size) {
		switch size.Field {
		case "state_value_proofs.proof_nodes":
			return ReasonOversizedStateProof, true
		case "segments.blocks.amount":
			return ReasonOversizedSegment, true
		}
	}
	var count *proof.BundleCountLimitError
	if errors.As(err, &count) {
		switch count.Field {
		case "headers":
			return ReasonOversizedHeaders, true
		case "commitments", "commitments.flat.sorted_headers", "total_flat_evidence_members":
			return ReasonOversizedEvidence, true
		case "segments", "segments.blocks", "total_segment_blocks":
			return ReasonOversizedSegment, true
		case "state_value_proofs", "state_value_proofs.proof_nodes":
			return ReasonOversizedStateProof, true
		}
	}
	return ReasonOK, false
}
