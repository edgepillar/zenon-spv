package verify

import (
	"fmt"
	"slices"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/proof"
)

// VerifyCommitment proves that evidence.Target was committed in the
// momentum at evidence.Height under that momentum's ContentHash, and
// that the committing momentum is followed by at least policy.W retained headers.
//
// Per zenon-spv-vault/spec/spv-implementation-guide.md §2.3 and §4.3:
//
//	VerifyCommitment(r_C(h), c, π_C, policy) -> {ACCEPT, REJECT, REFUSED}
//
// Algorithm (FlatContentEvidence arm):
//
//  1. Find the verified momentum at evidence.Height in state.RetainedWindow.
//     Not found → REFUSED/HeightOutOfWindow.
//  2. Enforce policy depth: tip.Height >= evidence.Height + policy.W
//     (W consecutive verified headers AFTER the queried height per
//     §2.3). Otherwise → REFUSED/InsufficientFinality (F2).
//  3. Recompute MomentumContent.Hash() over evidence.Flat.SortedHeaders.
//     Must equal that momentum's ContentHash field.
//     Mismatch → REJECT/InvalidContent.
//  4. Linear-scan SortedHeaders for evidence.Target.
//     Not found → REJECT/NotMember.
//  5. Otherwise → ACCEPT.
//
// state must be the result of a successful VerifyHeaders call:
// VerifyCommitment trusts state.RetainedWindow as the authoritative
// per-height ContentHash source. Calling with an unverified state is
// a programming error.
//
// Caveat (per bounded-verification-boundaries.md §G1, NG1, NG2):
// ACCEPT means "Target's (address, height, hash) triple appears under
// the same r_C the verifier accepted in the header chain." It does
// NOT verify that the underlying account block executed correctly
// (NG1) or that this is the only block at that (address, height) on
// the canonical chain (NG6). This binds a specific account-header identity;
// execution effects and state values are not proven.
func VerifyCommitment(state HeaderState, evidence proof.CommitmentEvidence, policy Policy) Result {
	if err := state.validateProtocolPolicy(policy); err != nil {
		return protocolFailure(err)
	}
	return verifyCommitmentInValidatedWindow(state, evidence, policy)
}

// verifyCommitmentInValidatedWindow requires a fully checked retention policy,
// profile and retained window. VerifiedState supplies privately owned immutable
// data checked at construction, resume and extension. The public low-level
// entry point above must validate its caller-owned state before using this path.
// Evidence remains caller-owned and is checked on every invocation.
func verifyCommitmentInValidatedWindow(state HeaderState, evidence proof.CommitmentEvidence, policy Policy) Result {
	return verifyCommitmentWithFlatContent(state, evidence, policy, nil)
}

// matchedFlatContent holds one list whose canonical hash matched an authenticated
// header during the current batch. The batch owns the lifetime of this reference.
type matchedFlatContent struct {
	root    chain.Hash
	members []chain.AccountHeader
}

func verifyCommitmentWithFlatContent(state HeaderState, evidence proof.CommitmentEvidence, policy Policy, previous *matchedFlatContent) Result {
	header, ok := state.HeaderAtHeight(evidence.Height)
	if !ok {
		message := fmt.Sprintf("height %d not in retained window", evidence.Height)
		if tip, hasTip := state.Tip(); hasTip {
			message += fmt.Sprintf(" %d..%d", state.RetainedWindow[0].Height, tip.Height)
		}
		return Result{
			Outcome:  OutcomeRefused,
			Reason:   ReasonHeightOutOfWindow,
			Message:  message,
			FailedAt: -1,
		}
	}
	// F2: enforce spec §2.3 — W consecutive verified headers AFTER
	// the queried height. K controls availability; this separate check
	// enforces depth even when a larger retained window contains the target.
	if tip, hasTip := state.Tip(); hasTip {
		if tip.Height < evidence.Height || tip.Height-evidence.Height < policy.W {
			return Result{
				Outcome:  OutcomeRefused,
				Reason:   ReasonInsufficientFinality,
				Message:  fmt.Sprintf("tip=%d does not have W=%d headers past target=%d", tip.Height, policy.W, evidence.Height),
				FailedAt: -1,
			}
		}
	}
	if evidence.Flat == nil {
		// Future: branch on evidence.Merkle != nil. For MVP only Flat
		// is supported; absence is REFUSED, not REJECT, since this is
		// a missing-evidence case from the verifier's perspective.
		return Result{
			Outcome:  OutcomeRefused,
			Reason:   ReasonMissingProof,
			Message:  "no commitment proof attached (need flat content evidence)",
			FailedAt: -1,
		}
	}
	members := evidence.Flat.SortedHeaders
	if policy.MaxFlatEvidenceMembers > 0 && len(members) > policy.MaxFlatEvidenceMembers {
		return Result{
			Outcome:  OutcomeRefused,
			Reason:   ReasonOversizedEvidence,
			Message:  fmt.Sprintf("flat evidence members=%d exceeds MaxFlatEvidenceMembers=%d", len(members), policy.MaxFlatEvidenceMembers),
			FailedAt: -1,
		}
	}
	sameContent := previous != nil && len(members) > 0 && previous.root == header.ContentHash &&
		slices.Equal(previous.members, members)
	if !sameContent {
		recomputed := chain.MomentumContentHash(members)
		if recomputed != header.ContentHash {
			return Result{
				Outcome:  OutcomeReject,
				Reason:   ReasonInvalidContent,
				Message:  fmt.Sprintf("recomputed=%x header.ContentHash=%x", recomputed, header.ContentHash),
				FailedAt: -1,
			}
		}
		if previous != nil && len(members) > 0 {
			*previous = matchedFlatContent{root: recomputed, members: members}
		}
	}
	if !containsAccountHeader(members, evidence.Target) {
		return Result{
			Outcome:  OutcomeReject,
			Reason:   ReasonNotMember,
			Message:  fmt.Sprintf("target (addr=%x, h=%d, hash=%x) not in committed content", evidence.Target.Address, evidence.Target.Height, evidence.Target.Hash),
			FailedAt: -1,
		}
	}
	result := accept()
	result.commitment = chain.HashHeight{Height: header.Height, Hash: header.HeaderHash}
	return withProtocolTrust(result.
		WithProven(
			GuaranteeContentInclusion,
		).
		WithNotProven(
			GuaranteeHeaderChainIntegrity,
			GuaranteeSignatureAuthenticity,
			GuaranteeProducerAuthorization,
			GuaranteeCanonicality,
			GuaranteeStateTransition,
		).
		WithTrust(
			TrustRetainedWindowDepth,
		), state.ProtocolProfile)
}

// VerifyCommitments validates a batch and returns one Result per
// evidence in input order. A REFUSED or REJECT on any evidence does
// NOT short-circuit subsequent evidence — wallets and explorers want
// to know which targets were proven and which weren't.
// Call PreflightCommitmentBounds first to apply batch resource limits; this
// legacy helper preserves its one-result-per-evidence contract.
func VerifyCommitments(state HeaderState, batch []proof.CommitmentEvidence, policy Policy) []Result {
	out := make([]Result, len(batch))
	for i, e := range batch {
		out[i] = VerifyCommitment(state, e, policy)
	}
	return out
}

func containsAccountHeader(slice []chain.AccountHeader, target chain.AccountHeader) bool {
	for _, h := range slice {
		if h.Equal(target) {
			return true
		}
	}
	return false
}
