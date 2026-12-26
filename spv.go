// SPDX-License-Identifier: MIT

/*
Package spv verifies native Zenon v1/v2 headers and account-block inclusion
offline. It operates under caller-selected anchor, profile, producer schedule,
and retention assumptions. It establishes bounded inclusion claims about the
accepted suffix. Canonicality, consensus finality, and state values remain
outside those claims.

The example of [VerifiedState.VerifyAccountBlock] checks a payment.
*/
package spv

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/proof"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

// HeaderBundle contains a version 1 JSON bundle. Use separate header and proof
// bundles. Keep the bytes stable until the call returns.
type HeaderBundle []byte

// GenesisTrustRoot identifies an independently selected starting momentum.
type GenesisTrustRoot struct {
	ChainID    uint64
	Height     uint64
	HeaderHash [32]byte
}

// ParseGenesisConfigJSON reads an anchor file in the CLI --genesis-config
// format under the CLI's rules. The file is one JSON object of at most 16 KiB.
// It names chain_id, height and header_hash exactly once each, with non-null
// values and no other names. Height and hash must be nonzero. Parsing checks
// only this structure. The caller selects and authenticates the anchor.
func ParseGenesisConfigJSON(raw []byte) (GenesisTrustRoot, error) {
	anchor, err := verify.DecodeGenesisConfig(raw)
	if err != nil {
		return GenesisTrustRoot{}, err
	}
	return GenesisTrustRoot{ChainID: anchor.ChainID, Height: anchor.Height, HeaderHash: anchor.HeaderHash}, nil
}

// Policy sets required successor depth W and retained capacity K. A zero W
// selects six successors. Zero RetainHeaders selects W+1, which leaves only the
// momentum exactly W below the tip to check. Select a larger K to check blocks
// of different ages. Explicit K requires W < K <= 4096. Native default bundle
// resource limits always apply.
type Policy struct {
	W             uint64
	RetainHeaders int
}

// VerifyOptions carries caller-selected verification settings. The profile
// and schedule use the native CLI JSON formats. Without a profile, only v1 is
// accepted. A supplied schedule makes producer-slot authorization required. An
// empty profile or schedule that is not nil is an error. The
// optional ExpectedContext pins these settings and is required for resume.
// Inputs must remain stable during construction and may be reused afterward.
type VerifyOptions struct {
	Policy               Policy
	ProtocolProfileJSON  []byte
	ProducerScheduleJSON []byte

	// KnownProducersJSON is a producer schedule file with producers that are known to be
	// real. A block is then accepted only in a momentum that MinKnownProducers different
	// ones of them have signed, either this momentum or a later one. Until then the
	// result is ReasonTooFewKnownProducers.
	//
	// Without known producers and without a producer schedule, a header with any key is
	// accepted, so whoever supplies the headers can make up momentums with payments in
	// them. With known producers, this needs the keys of that many of them. Only the
	// producers in the file count, not its heights, so a file from an earlier time still
	// works for later momentums. The caller is responsible for a trustworthy list.
	// Support is not finality.
	KnownProducersJSON []byte

	// MinKnownProducers goes with KnownProducersJSON. Either one without the other is an
	// error, so a file that could not be read does not turn the check off. Use 10 or more
	// on mainnet, because one operator can run several producers. One producer often
	// signs several momentums, so set Policy.RetainHeaders to a much larger number.
	MinKnownProducers int

	ExpectedContext *[32]byte
}

// Outcome is the verifier's tri-state decision. An empty Outcome has no result.
type Outcome string

const (
	// OutcomeAccept establishes only the guarantees in the result.
	OutcomeAccept Outcome = "ACCEPT"
	// OutcomeReject reports contradictory or invalid verification evidence.
	OutcomeReject Outcome = "REJECT"
	// OutcomeRefused reports unavailable, unsupported, or oversized evidence.
	OutcomeRefused Outcome = "REFUSED"
)

// Guarantee names a claim in the verifier's bounded guarantee vocabulary.
type Guarantee string

// A verification result establishes only the guarantees listed in Proven.
const (
	GuaranteeHeaderChainIntegrity  = Guarantee(verify.GuaranteeHeaderChainIntegrity)
	GuaranteeContentInclusion      = Guarantee(verify.GuaranteeContentInclusion)
	GuaranteeSignatureAuthenticity = Guarantee(verify.GuaranteeSignatureAuthenticity)
	GuaranteeProducerAuthorization = Guarantee(verify.GuaranteeProducerAuthorization)
	GuaranteeCanonicality          = Guarantee(verify.GuaranteeCanonicality)
	GuaranteeStateTransition       = Guarantee(verify.GuaranteeStateTransition)
	GuaranteeStateValueInclusion   = Guarantee(verify.GuaranteeStateValueInclusion)
)

// TrustAssumption names an external input or condition the result relies on.
type TrustAssumption string

// These labels identify the trust inputs required by the selected verifier path.
const (
	TrustConfiguredAnchor         = TrustAssumption(verify.TrustConfiguredAnchor)
	TrustPersistedState           = TrustAssumption(verify.TrustPersistedState)
	TrustExternalProtocolProfile  = TrustAssumption(verify.TrustExternalProtocolProfile)
	TrustExternalProducerSchedule = TrustAssumption(verify.TrustExternalProducerSchedule)
	TrustRetainedWindowDepth      = TrustAssumption(verify.TrustRetainedWindowDepth)
	TrustCheckpointAnchor         = TrustAssumption(verify.TrustCheckpointAnchor)
	TrustKnownProducers           = TrustAssumption(verify.TrustKnownProducers)
)

// Result carries a decision, native reason code and diagnostic details.
// Reason is one of the Reason constants. FailedAt is the index of a header or of
// a block in its segment, or -1. An accepted block of a segment has its index
// there too.
// For batches and segments, Items are in input order and the top-level
// decision is the worst outcome (REJECT, REFUSED, ACCEPT). Proof claims
// and identities are on the individual items. HasTarget marks an accepted
// inclusion and identifies the exact account block and committing momentum.
// An accepted account block also carries its fields in Block.
//
// NotProven of an accepted inclusion always lists the guarantees of the headers.
// The result of Extend shows whether they were established.
type Result struct {
	Outcome          Outcome
	Reason           string
	Message          string
	FailedAt         int
	Proven           []Guarantee
	NotProven        []Guarantee
	TrustAssumptions []TrustAssumption
	Items            []Result

	HasTarget      bool
	TargetAddress  [20]byte
	TargetHeight   uint64
	TargetHash     [32]byte
	MomentumHeight uint64
	MomentumHash   [32]byte
	Block          *AccountBlock
}

// Account-block types found in AccountBlock.BlockType. Genesis blocks have another
// type and are always refused.
const (
	BlockTypeUserSend        = chain.BlockTypeUserSend
	BlockTypeUserReceive     = chain.BlockTypeUserReceive
	BlockTypeContractSend    = chain.BlockTypeContractSend
	BlockTypeContractReceive = chain.BlockTypeContractReceive
)

// AccountBlock holds fields of an account block accepted by VerifyAccountBlock
// or VerifySegment. Verification recomputed the block hash from these fields,
// so they belong to the result's TargetHash. Read payment details here rather
// than parsing the bundle again. They describe this block only: a send does not
// show that its recipient received it, and DataHash commits to data the bundle
// does not carry. FromBlockHash names the send that a receive block consumes.
type AccountBlock struct {
	BlockType     uint64
	ToAddress     [20]byte
	Amount        *big.Int
	TokenStandard [10]byte
	FromBlockHash [32]byte
	DataHash      [32]byte
}

// VerifiedState is an immutable verified window. Copies can be used
// concurrently. The zero value cannot provide evidence.
type VerifiedState struct {
	state  verify.VerifiedState
	anchor GenesisTrustRoot
}

// MarshalJSON always fails. Use Save to persist a state.
func (s VerifiedState) MarshalJSON() ([]byte, error) { return s.state.MarshalJSON() }

// UnmarshalJSON always fails. Use LoadTrustedState to restore a state.
func (s *VerifiedState) UnmarshalJSON(raw []byte) error { return s.state.UnmarshalJSON(raw) }

// ContextFingerprint returns the verifier's settings fingerprint for the
// supplied anchor and options. Leave ExpectedContext nil to derive a pin.
// A supplied pin must match. The fingerprint commits to the settings. The
// caller is responsible for selecting and authenticating the trust inputs.
func ContextFingerprint(anchor GenesisTrustRoot, opts VerifyOptions) ([32]byte, error) {
	state, err := NewVerifiedState(anchor, opts)
	if err != nil {
		return [32]byte{}, err
	}
	context, err := state.state.VerificationContext()
	if err != nil {
		return [32]byte{}, err
	}
	if context.Fingerprint == nil {
		return [32]byte{}, verify.ErrContextFingerprintUnavailable
	}
	return *context.Fingerprint, nil
}

// NewVerifiedState constructs an empty window. Supply headers with Extend.
func NewVerifiedState(anchor GenesisTrustRoot, opts VerifyOptions) (VerifiedState, error) {
	native, err := nativeOptions(opts)
	if err != nil {
		return VerifiedState{}, err
	}
	state, err := verify.NewVerifiedState(nativeAnchor(anchor), native)
	if err != nil {
		return VerifiedState{}, err
	}
	if opts.ExpectedContext != nil {
		if err := state.RequireContextFingerprint(*opts.ExpectedContext); err != nil {
			return VerifiedState{}, err
		}
	}
	return VerifiedState{state: state, anchor: anchor}, nil
}

// LoadTrustedState opens an existing trusted local checkpoint. ExpectedContext
// must be selected independently of the checkpoint. It pins the verification
// settings. The caller supplies trust in the file and its evicted ancestry.
// A missing file gives an error that matches fs.ErrNotExist.
func LoadTrustedState(path string, anchor GenesisTrustRoot, opts VerifyOptions) (VerifiedState, error) {
	if opts.ExpectedContext == nil || *opts.ExpectedContext == [32]byte{} {
		return VerifiedState{}, errors.New("trusted state requires an independently selected context fingerprint")
	}
	native, err := nativeOptions(opts)
	if err != nil {
		return VerifiedState{}, err
	}
	state, err := verify.LoadPinnedTrustedState(path, nativeAnchor(anchor), native, *opts.ExpectedContext)
	if err != nil {
		return VerifiedState{}, err
	}
	return VerifiedState{state: state, anchor: anchor}, nil
}

// Extend verifies a header-only bundle. It returns the original state unless
// the whole extension is accepted. Malformed input returns a Go error. The
// extended window must hold at least Policy.W headers.
func (s VerifiedState) Extend(headers HeaderBundle) (Result, VerifiedState, error) {
	bundle, result, err := s.decodeBundle(headers, true)
	if err != nil || result.Outcome != "" {
		return result, s, err
	}
	r, next := s.state.Extend(bundle.Headers)
	return publicResult(r), VerifiedState{state: next, anchor: s.anchor}, nil
}

// VerifyCommitment checks the indexed commitment in a proof-only bundle. It accepts
// valid evidence for any block, so compare the result's target with the expected one.
func (s VerifiedState) VerifyCommitment(proofs HeaderBundle, index int) (Result, error) {
	bundle, result, err := s.decodeBundle(proofs, false)
	if err != nil || result.Outcome != "" {
		return result, err
	}
	if index < 0 || index >= len(bundle.Commitments) {
		return decision(OutcomeRefused, verify.ReasonMissingEvidence, "commitment index outside bundle"), nil
	}
	evidence := bundle.Commitments[index]
	return inclusionResult(s.state.VerifyCommitment(evidence), evidence.Target), nil
}

// VerifyCommitments checks all commitments in a proof-only bundle.
func (s VerifiedState) VerifyCommitments(proofs HeaderBundle) (Result, error) {
	bundle, result, err := s.decodeBundle(proofs, false)
	if err != nil || result.Outcome != "" {
		return result, err
	}
	if len(bundle.Commitments) == 0 {
		return decision(OutcomeRefused, verify.ReasonMissingEvidence, "bundle carries no commitments"), nil
	}
	rows := s.state.VerifyCommitments(bundle.Commitments)
	items := make([]Result, len(rows))
	for i, row := range rows {
		items[i] = inclusionResult(row, bundle.Commitments[i].Target)
	}
	return aggregate(items), nil
}

// VerifySegment checks the indexed account segment and its commitment
// candidates in a proof-only bundle. Each accepted block identifies the
// committing momentum selected by verification and carries its verified
// fields in Block. As with VerifyCommitment, compare its target with the
// expected one. VerifyAccountBlock does this for a single block.
func (s VerifiedState) VerifySegment(proofs HeaderBundle, index int) (Result, error) {
	bundle, result, err := s.decodeBundle(proofs, false)
	if err != nil || result.Outcome != "" {
		return result, err
	}
	if index < 0 || index >= len(bundle.Segments) {
		return decision(OutcomeRefused, verify.ReasonMissingEvidence, "segment index outside bundle"), nil
	}
	segment := bundle.Segments[index]
	if len(segment.Blocks) == 0 {
		return publicResult(s.state.VerifySegment(segment, bundle.Commitments).Blocks[0]), nil
	}
	return aggregate(s.segmentItems(segment, bundle.Commitments)), nil
}

func (s VerifiedState) segmentItems(segment proof.AccountSegment, commitments []proof.CommitmentEvidence) []Result {
	rows := s.state.VerifySegment(segment, commitments).Blocks
	items := make([]Result, len(rows))
	for i, row := range rows {
		block := segment.Blocks[i]
		items[i] = inclusionResult(row, chain.AccountHeader{Address: block.Address, Height: block.Height, Hash: block.BlockHash})
		if items[i].HasTarget {
			items[i].Block = verifiedBlock(block)
		}
	}
	return items
}

// VerifyAccountBlock checks one account block, for example a payment, that the caller
// names by its account and its height in that account. A proof-only bundle about other
// blocks is refused with ReasonMissingEvidence, even if its evidence is valid. If the
// bundle contains the block several times, the first copy counts. An accepted result
// carries the verified fields in Block. The caller still has to compare the type,
// recipient, token and amount with the expected ones.
func (s VerifiedState) VerifyAccountBlock(proofs HeaderBundle, account [20]byte, height uint64) (Result, error) {
	bundle, result, err := s.decodeBundle(proofs, false)
	if err != nil || result.Outcome != "" {
		return result, err
	}
	for _, segment := range bundle.Segments {
		for _, block := range segment.Blocks {
			if segment.Address == account && block.Height == height {
				// Alone, the result does not depend on the other blocks of the segment.
				segment.Blocks = []chain.AccountBlock{block}
				result = s.segmentItems(segment, bundle.Commitments)[0]
				result.FailedAt = -1
				return result, nil
			}
		}
	}
	return decision(OutcomeRefused, verify.ReasonMissingEvidence,
		fmt.Sprintf("the bundle does not contain block %d of %s", height, FormatAddress(account))), nil
}

// ProducerSupport tells how far the known producers support the retained momentums.
type ProducerSupport struct {
	Listed        int    // different producers in KnownProducersJSON
	Active        int    // how many of them signed a retained momentum
	Required      int    // MinKnownProducers
	ThroughHeight uint64 // last momentum with the required support, or 0 for none
}

// ProducerSupport tells how far the known producers of VerifyOptions support the retained
// momentums. If ThroughHeight stays behind the tip while the state grows, the headers may
// be made up. It does not replace the check of a block, which also needs Policy.W later
// momentums. Without known producers, ok is false.
func (s VerifiedState) ProducerSupport() (support ProducerSupport, ok bool) {
	native, ok := s.state.ProducerSupport()
	return ProducerSupport(native), ok
}

// Save atomically replaces the given local checkpoint. The caller coordinates
// exclusive writes to the path and protects the resulting file's provenance.
func (s VerifiedState) Save(path string) error {
	return s.state.Save(path)
}

// ContextFingerprint returns the settings fingerprint of this verified state.
// The zero state has no fingerprint. Compare the result with an independently
// selected settings pin when passing the state to a consumer.
func (s VerifiedState) ContextFingerprint() ([32]byte, bool) {
	context, err := s.state.VerificationContext()
	if err != nil || context.Fingerprint == nil {
		return [32]byte{}, false
	}
	return *context.Fingerprint, true
}

// Tip returns the newest retained height and hash, when present.
func (s VerifiedState) Tip() (height uint64, hash [32]byte, ok bool) {
	h, ok := s.state.Tip()
	return h.Height, h.HeaderHash, ok
}

// HeaderAtHeight returns the hash of a retained header, when present.
func (s VerifiedState) HeaderAtHeight(height uint64) (hash [32]byte, ok bool) {
	h, ok := s.state.HeaderAtHeight(height)
	return h.HeaderHash, ok
}

// TimeAtHeight returns the time of a retained momentum in UTC, when present. The time of
// the tip tells how old the state is: nodes that stand still, or that are far behind, give
// no error. The time at Result.MomentumHeight tells when a payment was confirmed.
//
// The producer of a momentum sets its time, and the times in a state always increase. The
// time of a made-up momentum can be wrong. ok is also false for a time after the year 9999,
// which only a made-up momentum has.
func (s VerifiedState) TimeAtHeight(height uint64) (t time.Time, ok bool) {
	h, ok := s.state.HeaderAtHeight(height)
	if !ok {
		return time.Time{}, false
	}
	return chain.UnixTime(h.TimestampUnix)
}

func nativeAnchor(anchor GenesisTrustRoot) verify.GenesisTrustRoot {
	return verify.GenesisTrustRoot{ChainID: anchor.ChainID, Height: anchor.Height, HeaderHash: anchor.HeaderHash}
}

func nativeOptions(opts VerifyOptions) (verify.VerifyOptions, error) {
	policy := verify.DefaultPolicy()
	if opts.Policy.W != 0 {
		policy.W = opts.Policy.W
	}
	policy.RetainHeaders = opts.Policy.RetainHeaders
	if opts.ProtocolProfileJSON != nil { // an empty file must not turn this check off
		if len(opts.ProtocolProfileJSON) == 0 {
			return verify.VerifyOptions{}, errors.New("ProtocolProfileJSON is empty; without a profile it must be nil")
		}
		if len(opts.ProtocolProfileJSON) > verify.MaxProtocolProfileBytes {
			return verify.VerifyOptions{}, errors.New("protocol profile exceeds 16 KiB")
		}
		var profile verify.ProtocolProfile
		if err := json.Unmarshal(opts.ProtocolProfileJSON, &profile); err != nil {
			return verify.VerifyOptions{}, fmt.Errorf("protocol profile: %w", err)
		}
		policy.ProtocolProfile = &profile
	}
	native := verify.VerifyOptions{Policy: policy}
	if opts.ProducerScheduleJSON != nil { // an empty file must not turn this check off
		if len(opts.ProducerScheduleJSON) == 0 {
			return verify.VerifyOptions{}, errors.New("ProducerScheduleJSON is empty; without a schedule it must be nil")
		}
		schedule, err := verify.DecodeProducerScheduleJSON(opts.ProducerScheduleJSON)
		if err != nil {
			return verify.VerifyOptions{}, err
		}
		native.ProducerAuth = verify.ProducerAuthOptions{
			Mode: verify.ProducerAuthRequired, Authorizer: verify.NewScheduleAuthorizer(schedule),
		}
	}
	if opts.KnownProducersJSON != nil || opts.MinKnownProducers != 0 {
		switch {
		case len(opts.KnownProducersJSON) == 0:
			return verify.VerifyOptions{}, errors.New("KnownProducersJSON is empty; without known producers it must be nil, and MinKnownProducers must be 0")
		case opts.MinKnownProducers == 0:
			return verify.VerifyOptions{}, errors.New("KnownProducersJSON needs MinKnownProducers; use 10 or more on mainnet")
		}
		schedule, err := verify.DecodeProducerScheduleJSON(opts.KnownProducersJSON)
		if err != nil {
			return verify.VerifyOptions{}, fmt.Errorf("known producers: %w", err)
		}
		native.KnownProducers = verify.KnownProducerOptions{Known: verify.KnownProducersIn(schedule), Minimum: opts.MinKnownProducers}
	}
	return native, nil
}

func (s VerifiedState) decodeBundle(data HeaderBundle, headersOnly bool) (proof.HeaderBundle, Result, error) {
	if s.anchor.Height == 0 {
		return proof.HeaderBundle{}, decision(OutcomeRefused, verify.ReasonUninitializedState, "verified state is not initialized"), nil
	}
	policy := verify.DefaultPolicy()
	bundle, err := proof.UnmarshalHeaderBundleJSONWithLimits(data, policy.MaxBundleBytes, policy.BundleDecodeLimits())
	if err != nil {
		if reason, limited := verify.BundleLoadLimitReason(err); limited {
			return proof.HeaderBundle{}, decision(OutcomeRefused, reason, err.Error()), nil
		}
		return proof.HeaderBundle{}, Result{}, err
	}
	switch {
	case bundle.ChainID != s.anchor.ChainID:
		return proof.HeaderBundle{}, decision(OutcomeReject, verify.ReasonChainIDMismatch,
			fmt.Sprintf("the bundle is for chain %d, and this state for chain %d", bundle.ChainID, s.anchor.ChainID)), nil
	case bundle.ClaimedGenesis != s.anchor.HeaderHash:
		return proof.HeaderBundle{}, decision(OutcomeReject, verify.ReasonGenesisMismatch,
			fmt.Sprintf("the bundle was collected for another anchor: claimed_genesis=%x, but this state has %x", bundle.ClaimedGenesis, s.anchor.HeaderHash)), nil
	case headersOnly && (len(bundle.Commitments) != 0 || len(bundle.Segments) != 0 || len(bundle.StateValueProofs) != 0):
		return proof.HeaderBundle{}, Result{}, errors.New("extend requires a header-only bundle")
	case !headersOnly && len(bundle.Headers) != 0:
		return proof.HeaderBundle{}, Result{}, errors.New("verification requires a proof-only bundle")
	case len(bundle.StateValueProofs) != 0:
		return proof.HeaderBundle{}, decision(OutcomeRefused, verify.ReasonUnsupportedStateCommitment, "native inclusion has no state-value verifier"), nil
	}
	return bundle, Result{}, nil
}

func decision(outcome Outcome, reason verify.ReasonCode, message string) Result {
	return Result{Outcome: outcome, Reason: reason.String(), Message: message, FailedAt: -1}
}

func publicResult(r verify.Result) Result {
	return Result{
		Outcome: Outcome(r.Outcome.String()), Reason: r.Reason.String(), Message: r.Message, FailedAt: r.FailedAt,
		Proven: copyLabels[Guarantee](r.Proven), NotProven: copyLabels[Guarantee](r.NotProven),
		TrustAssumptions: copyLabels[TrustAssumption](r.TrustAssumptions),
	}
}

func copyLabels[To, From ~string](labels []From) []To {
	if len(labels) == 0 {
		return nil
	}
	out := make([]To, len(labels))
	for i, label := range labels {
		out[i] = To(label)
	}
	return out
}

func inclusionResult(r verify.Result, target chain.AccountHeader) Result {
	result := publicResult(r)
	if momentum, ok := r.Commitment(); ok {
		result.HasTarget = true
		result.TargetAddress, result.TargetHeight, result.TargetHash = target.Address, target.Height, target.Hash
		result.MomentumHeight, result.MomentumHash = momentum.Height, momentum.Hash
	}
	return result
}

// verifiedBlock copies the fields that the verifier hashed. A nil amount
// hashes as zero.
func verifiedBlock(b chain.AccountBlock) *AccountBlock {
	amount := new(big.Int)
	if b.Amount != nil {
		amount.Set(b.Amount)
	}
	return &AccountBlock{
		BlockType: b.BlockType, ToAddress: b.ToAddress, Amount: amount, TokenStandard: b.TokenStandard,
		FromBlockHash: b.FromBlockHash, DataHash: b.DataHash,
	}
}

func aggregate(items []Result) Result {
	result := decision(OutcomeAccept, verify.ReasonOK, "")
	for _, item := range items {
		if item.Outcome == OutcomeReject || (item.Outcome == OutcomeRefused && result.Outcome == OutcomeAccept) {
			result.Outcome, result.Reason, result.Message, result.FailedAt = item.Outcome, item.Reason, item.Message, item.FailedAt
			if item.Outcome == OutcomeReject {
				break
			}
		}
	}
	result.Items = items
	return result
}
