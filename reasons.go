// SPDX-License-Identifier: MIT

package spv

// Values of Result.Reason. For the meaning of each one and what to do, see
// https://github.com/edgepillar/zenon-spv/blob/main/docs/verification-reports.md#reason-codes
const (
	ReasonOK = "ReasonOK"

	// The evidence is not sufficient yet, or it answers another question.
	ReasonInsufficientFinality = "ReasonInsufficientFinality" // fewer than W momentums follow
	ReasonTooFewKnownProducers = "ReasonTooFewKnownProducers" // fewer than MinKnownProducers support the momentum
	ReasonHeightOutOfWindow    = "ReasonHeightOutOfWindow"    // above the tip, or no longer retained
	ReasonMissingEvidence      = "ReasonMissingEvidence"      // nothing to check, or not the requested block
	ReasonMissingProof         = "ReasonMissingProof"         // no commitment for this block
	ReasonGenesisMismatch      = "ReasonGenesisMismatch"      // collected for another anchor
	ReasonWindowNotMet         = "ReasonWindowNotMet"         // the state would hold fewer than W headers

	// Settings and trust inputs.
	ReasonChainIDMismatch         = "ReasonChainIDMismatch"
	ReasonCheckpointMismatch      = "ReasonCheckpointMismatch"
	ReasonProtocolProfileRequired = "ReasonProtocolProfileRequired"
	ReasonProtocolProfileCoverage = "ReasonProtocolProfileCoverage"
	ReasonHeaderVersionInactive   = "ReasonHeaderVersionInactive"
	ReasonUnauthorizedProducer    = "ReasonUnauthorizedProducer"
	ReasonProducerSetUnknown      = "ReasonProducerSetUnknown"
	ReasonUninitializedState      = "ReasonUninitializedState"

	// Headers. Some of these also apply to account blocks.
	ReasonBrokenLinkage            = "ReasonBrokenLinkage"
	ReasonHeightNonMonotonic       = "ReasonHeightNonMonotonic"
	ReasonTimestampNotIncreasing   = "ReasonTimestampNotIncreasing"
	ReasonInvalidHash              = "ReasonInvalidHash"
	ReasonPublicKeyMissing         = "ReasonPublicKeyMissing"
	ReasonSignatureMissing         = "ReasonSignatureMissing"
	ReasonInvalidSignature         = "ReasonInvalidSignature"
	ReasonInvalidResourcePrice     = "ReasonInvalidResourcePrice"
	ReasonUnsupportedHeaderVersion = "ReasonUnsupportedHeaderVersion"

	// Inclusion and account blocks.
	ReasonInvalidContent                 = "ReasonInvalidContent"
	ReasonNotMember                      = "ReasonNotMember"
	ReasonParentNotAccepted              = "ReasonParentNotAccepted"
	ReasonAddressMismatch                = "ReasonAddressMismatch"
	ReasonPublicKeyAddressMismatch       = "ReasonPublicKeyAddressMismatch"
	ReasonEmbeddedMustNotSign            = "ReasonEmbeddedMustNotSign"
	ReasonInvalidAmount                  = "ReasonInvalidAmount"
	ReasonInvalidAccountBlockEnvelope    = "ReasonInvalidAccountBlockEnvelope"
	ReasonUnsupportedAccountBlockVersion = "ReasonUnsupportedAccountBlockVersion"
	ReasonUnsupportedAccountBlockType    = "ReasonUnsupportedAccountBlockType"
	ReasonUnsupportedStateCommitment     = "ReasonUnsupportedStateCommitment"

	// Size limits.
	ReasonOversizedBundle     = "ReasonOversizedBundle"
	ReasonOversizedHeaders    = "ReasonOversizedHeaders"
	ReasonOversizedEvidence   = "ReasonOversizedEvidence"
	ReasonOversizedSegment    = "ReasonOversizedSegment"
	ReasonOversizedStateProof = "ReasonOversizedStateProof"
)
