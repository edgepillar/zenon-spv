// SPDX-License-Identifier: MIT

package verify

import (
	"errors"
	"fmt"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/proof"
)

// DefaultMinKnownProducers is the usual Minimum of KnownProducerOptions. One operator can
// run several producers, on mainnet probably five. The numbers are in
// docs/producer-set-verification.md.
const DefaultMinKnownProducers = 10

// KnownProducers are producers that the caller trusts to be real, usually because
// several nodes named them at an earlier time. Unlike a ProducerSchedule in
// ProducerAuthOptions, they say nothing about who had to produce a momentum. They only
// tell real producers from made-up ones, so the list stays useful for later momentums.
type KnownProducers struct {
	chainID      uint64
	scheduleHash chain.Hash
	addresses    map[chain.Address]bool
}

// KnownProducersIn returns the different producers that a validated schedule names. Its
// heights and times do not matter here.
func KnownProducersIn(schedule *ProducerSchedule) KnownProducers {
	known := KnownProducers{chainID: schedule.ChainID, scheduleHash: schedule.ScheduleHash, addresses: make(map[chain.Address]bool)}
	for _, entry := range schedule.Entries {
		known.addresses[entry.ProducingAddr] = true
	}
	return known
}

// Count returns the number of known producers.
func (k KnownProducers) Count() int { return len(k.addresses) }

// KnownProducerOptions let a VerifiedState accept a block only in a momentum that at least
// Minimum different known producers support. A producer supports the momentum that it
// signed and every earlier one, because each momentum contains the hash of the one before
// it. Whoever makes up momentums cannot reach the minimum without the keys of that many
// producers. The zero value requires no support.
//
// The check is as good as the list. It is no proof of canonicality or finality: after a
// split of the network, both branches can have support.
type KnownProducerOptions struct {
	Known   KnownProducers
	Minimum int
}

func (o KnownProducerOptions) enabled() bool { return o.Minimum != 0 || o.Known.addresses != nil }

// ValidateFor tells why these options cannot work in a state with this anchor and policy.
func (o KnownProducerOptions) ValidateFor(anchor GenesisTrustRoot, policy Policy) error {
	if !o.enabled() {
		return nil
	}
	if o.Known.Count() == 0 {
		return errors.New("the list of known producers is missing")
	}
	if o.Known.chainID != anchor.ChainID {
		return fmt.Errorf("the known producers are for chain %d, and this state for chain %d", o.Known.chainID, anchor.ChainID)
	}
	if o.Minimum < 1 || o.Minimum > o.Known.Count() {
		return fmt.Errorf("the required number of known producers is %d, but it must be between 1 and the %d that are listed", o.Minimum, o.Known.Count())
	}
	if capacity := capacityForPolicy(policy); o.Minimum > capacity {
		return fmt.Errorf("a state that keeps %d headers cannot show the support of %d producers, because one producer often signs several headers; retain more, for example %d", capacity, o.Minimum, MaxRetainHeaders)
	}
	return nil
}

// supportedThrough returns the height of the last momentum in the window with the required
// support, or 0 for none. Every earlier momentum of the window has it too.
func (o KnownProducerOptions) supportedThrough(window []chain.Header) uint64 {
	if !o.enabled() {
		return 0
	}
	seen := make(map[chain.Address]bool, o.Minimum)
	for i := len(window) - 1; i >= 0; i-- {
		if producer := chain.PubKeyToAddress(window[i].PublicKey); o.Known.addresses[producer] {
			seen[producer] = true
			if len(seen) == o.Minimum {
				return window[i].Height
			}
		}
	}
	return 0
}

// ProducerSupport tells how far the known producers support a retained window.
type ProducerSupport struct {
	Listed        int    // different producers in the list
	Active        int    // how many of them signed a retained momentum
	Required      int    // how many must support the momentum of a block
	ThroughHeight uint64 // last momentum with the required support, or 0 for none
}

// ProducerSupport tells how far the known producers of these options support the retained
// momentums. Without known producers, ok is false.
func (s VerifiedState) ProducerSupport() (support ProducerSupport, ok bool) {
	if s.data == nil || !s.data.opts.KnownProducers.enabled() {
		return ProducerSupport{}, false
	}
	options := s.data.opts.KnownProducers
	active := make(map[chain.Address]bool)
	for _, header := range s.data.state.RetainedWindow {
		if producer := chain.PubKeyToAddress(header.PublicKey); options.Known.addresses[producer] {
			active[producer] = true
		}
	}
	return ProducerSupport{Listed: options.Known.Count(), Active: len(active),
		Required: options.Minimum, ThroughHeight: s.data.supportedThrough}, true
}

// requireSupport refuses an accepted inclusion while too few known producers support its
// momentum. Accepting headers needs no support, because it comes from later headers.
func (s VerifiedState) requireSupport(height uint64, r Result) Result {
	options := s.data.opts.KnownProducers
	if r.Outcome != OutcomeAccept || !options.enabled() {
		return r
	}
	if through := s.data.supportedThrough; height > through {
		message := fmt.Sprintf("fewer than %d known producers support momentum %d", options.Minimum, height)
		if through != 0 {
			message += fmt.Sprintf("; the last one with enough support is %d", through)
		}
		return refuse(ReasonTooFewKnownProducers, message)
	}
	return r.WithTrust(TrustKnownProducers)
}

// checkCommitment is the commitment check of this state for the blocks of a segment.
func (s VerifiedState) checkCommitment(state HeaderState, evidence proof.CommitmentEvidence, policy Policy) Result {
	return s.requireSupport(evidence.Height, verifyCommitmentInValidatedWindow(state, evidence, policy))
}
