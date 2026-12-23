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

// SupportedThrough returns the last retained momentum that at least minimum different
// known producers support. A producer supports the momentum that it signed and every
// earlier one, because each momentum contains the hash of the one before it. Whoever
// makes up momentums cannot reach the minimum without the keys of that many producers.
//
// All earlier momentums of the window are supported too. ok is false if none is. The
// result is no proof of canonicality or finality, and it is as good as the list.
func (s VerifiedState) SupportedThrough(known KnownProducers, minimum int) (height uint64, ok bool, err error) {
	if s.data == nil {
		return 0, false, ErrUninitializedState
	}
	if known.chainID != s.data.state.Genesis.ChainID {
		return 0, false, fmt.Errorf("the known producers are for chain %d, and this state for chain %d", known.chainID, s.data.state.Genesis.ChainID)
	}
	if minimum < 1 || minimum > known.Count() {
		return 0, false, fmt.Errorf("the required number of known producers is %d, but it must be between 1 and the %d that are listed", minimum, known.Count())
	}
	window := s.data.state.RetainedWindow
	seen := make(map[chain.Address]bool, minimum)
	for i := len(window) - 1; i >= 0; i-- {
		producer := chain.PubKeyToAddress(window[i].PublicKey)
		if known.addresses[producer] {
			seen[producer] = true
		}
		if len(seen) == minimum {
			return window[i].Height, true, nil
		}
	}
	return 0, false, nil
}
