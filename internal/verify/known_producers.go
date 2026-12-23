// SPDX-License-Identifier: MIT

package verify

import (
	"fmt"

	"github.com/edgepillar/zenon-spv/internal/chain"
)

// KnownProducers are producers that the caller trusts to be real, usually because
// several nodes named them at an earlier time. Unlike a ProducerSchedule in
// ProducerAuthOptions, they say nothing about who had to produce a momentum. They only
// tell real producers from made-up ones, so the list stays useful for later momentums.
type KnownProducers struct {
	chainID   uint64
	addresses map[chain.Address]bool
}

// KnownProducersIn returns the different producers that a validated schedule names. Its
// heights and times do not matter here.
func KnownProducersIn(schedule *ProducerSchedule) KnownProducers {
	known := KnownProducers{chainID: schedule.ChainID, addresses: make(map[chain.Address]bool)}
	for _, entry := range schedule.Entries {
		known.addresses[entry.ProducingAddr] = true
	}
	return known
}

// Count returns the number of known producers.
func (k KnownProducers) Count() int { return len(k.addresses) }

// ProducerSupport tells how far known producers support a retained window.
type ProducerSupport struct {
	Listed        int    // different producers in the list
	Active        int    // how many of them signed a retained momentum
	ThroughHeight uint64 // last momentum with the required support, or 0 for none
}

// ProducerSupport finds the last retained momentum that at least minimum different known
// producers support. A producer supports the momentum that it signed and every earlier
// one, because each momentum contains the hash of the one before it. Whoever makes up
// momentums cannot reach the minimum without the keys of that many producers.
//
// All earlier momentums of the window are supported too. The result is as good as the
// list. It is no proof of canonicality or finality: after a split of the network, both
// branches can have support.
func (s VerifiedState) ProducerSupport(known KnownProducers, minimum int) (ProducerSupport, error) {
	if s.data == nil {
		return ProducerSupport{}, ErrUninitializedState
	}
	if known.chainID != s.data.state.Genesis.ChainID {
		return ProducerSupport{}, fmt.Errorf("the known producers are for chain %d, and this state for chain %d", known.chainID, s.data.state.Genesis.ChainID)
	}
	if minimum < 1 || minimum > known.Count() {
		return ProducerSupport{}, fmt.Errorf("the required number of known producers is %d, but it must be between 1 and the %d that are listed", minimum, known.Count())
	}
	if minimum > s.data.state.Capacity {
		return ProducerSupport{}, fmt.Errorf("a state that keeps %d headers cannot show the support of %d producers; retain more headers", s.data.state.Capacity, minimum)
	}
	support := ProducerSupport{Listed: known.Count()}
	window := s.data.state.RetainedWindow
	seen := make(map[chain.Address]bool)
	for i := len(window) - 1; i >= 0; i-- {
		producer := chain.PubKeyToAddress(window[i].PublicKey)
		if known.addresses[producer] {
			seen[producer] = true
		}
		if support.ThroughHeight == 0 && len(seen) == minimum {
			support.ThroughHeight = window[i].Height
		}
	}
	support.Active = len(seen)
	return support, nil
}
