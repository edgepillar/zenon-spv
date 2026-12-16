// SPDX-License-Identifier: MIT

package bitcoin

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
)

const (
	// medianTimeSpan is Bitcoin Core's CBlockIndex::nMedianTimeSpan.
	medianTimeSpan = 11
	// MaxChainLength bounds the headers one Chain retains, counting its
	// checkpoint: about twenty years of blocks, or 40 MiB of records.
	MaxChainLength = 1 << 20
)

var (
	// ErrCheckpoint reports an internally inconsistent checkpoint.
	ErrCheckpoint = errors.New("bitcoin: invalid checkpoint")
	// ErrLinkage reports a header that does not link to its predecessor.
	ErrLinkage = errors.New("bitcoin: header does not link to its predecessor")
	// ErrDifficulty reports nBits other than the required value.
	ErrDifficulty = errors.New("bitcoin: unexpected difficulty bits")
	// ErrTimeTooOld reports a time not above the median time past.
	ErrTimeTooOld = errors.New("bitcoin: header time is not after the median time past")
	// ErrVersion reports a version below an active buried deployment's floor.
	ErrVersion = errors.New("bitcoin: obsolete header version")
	// ErrChainLength reports a chain beyond MaxChainLength or height 2^32-1.
	ErrChainLength = errors.New("bitcoin: chain exceeds its retained length")
)

// Checkpoint is trusted state at one mainnet height. Every field comes from
// the caller's trust configuration, not from the peer supplying headers.
type Checkpoint struct {
	Height uint32
	Header Header
	// PeriodStartTime is the time of the block at Height - Height%2016. It
	// equals Header.Time when Height is a retarget height.
	PeriodStartTime uint32
	// PriorTimes lists the times of the min(10, Height) blocks before
	// Height, oldest first. With Header.Time it forms the MTP window.
	PriorTimes []uint32
}

// ExtendError identifies the first submitted header that failed. Height is
// the height that header would occupy, or the tip height for ErrChainLength.
// The chain is unchanged whenever Extend or Connect returns an error.
type ExtendError struct {
	Index  int
	Height uint32
	Err    error
}

func (e *ExtendError) Error() string {
	return fmt.Sprintf("bitcoin: header %d at height %d: %v", e.Index, e.Height, e.Err)
}

func (e *ExtendError) Unwrap() error { return e.Err }

// entry is the retained record of one verified header.
type entry struct {
	hash Hash
	time uint32
	bits uint32
}

// Chain is the active header chain verified from a Checkpoint. It is not
// safe for concurrent use. The checkpoint is final: no branch replaces it.
// Work counts only headers after the checkpoint, so it compares branches
// that share that checkpoint.
type Chain struct {
	params     *Params
	base       uint32
	basePeriod uint32
	prior      []uint32
	entries    []entry
	tip        Header
	work       *big.Int
}

// NewChain checks the checkpoint's internal consistency and proof of work.
// It cannot check that the checkpoint belongs to the most-work chain.
func NewChain(p *Params, cp Checkpoint) (*Chain, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: parameters are required", ErrCheckpoint)
	}
	switch {
	case len(cp.PriorTimes) != int(min(cp.Height, medianTimeSpan-1)):
		return nil, fmt.Errorf("%w: need %d prior times, got %d", ErrCheckpoint,
			min(cp.Height, medianTimeSpan-1), len(cp.PriorTimes))
	case cp.Height%p.RetargetInterval() == 0 && cp.PeriodStartTime != cp.Header.Time:
		return nil, fmt.Errorf("%w: retarget height must start its own period", ErrCheckpoint)
	case cp.Header.Version < p.MinimumVersion(cp.Height):
		return nil, fmt.Errorf("%w: %w", ErrCheckpoint, ErrVersion)
	case cp.Height == 0 && !cp.Header.PrevBlock.isZero():
		return nil, fmt.Errorf("%w: height 0 must have no parent", ErrCheckpoint)
	}
	hash := cp.Header.BlockHash()
	if err := p.CheckProofOfWork(hash, cp.Header.Bits); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCheckpoint, err)
	}
	return &Chain{
		params:     p,
		base:       cp.Height,
		basePeriod: cp.PeriodStartTime,
		prior:      slices.Clone(cp.PriorTimes),
		entries:    []entry{{hash: hash, time: cp.Header.Time, bits: cp.Header.Bits}},
		tip:        cp.Header,
		work:       new(big.Int),
	}, nil
}

func (h Hash) isZero() bool { return h == Hash{} }

// Height returns the tip height.
func (c *Chain) Height() uint32 { return c.base + uint32(len(c.entries)-1) }

// Tip returns the tip header and its hash.
func (c *Chain) Tip() (Header, Hash) { return c.tip, c.entries[len(c.entries)-1].hash }

// Work returns a copy of the cumulative work of headers after the checkpoint.
func (c *Chain) Work() *big.Int { return new(big.Int).Set(c.work) }

// MedianTimePast returns the median of the tip and up to ten prior times.
func (c *Chain) MedianTimePast() uint32 { return medianTimePast(c.stateAt(c.Height()).times) }

// HashAt returns the active chain's hash at height, if retained.
func (c *Chain) HashAt(height uint32) (Hash, bool) {
	if height < c.base || height > c.Height() {
		return Hash{}, false
	}
	return c.entries[height-c.base].hash, true
}

// Confirmations returns the tip-relative depth of hash at height: one for
// the tip itself. It is false when the active chain does not contain it.
func (c *Chain) Confirmations(height uint32, hash Hash) (uint32, bool) {
	got, ok := c.HashAt(height)
	if !ok || got != hash {
		return 0, false
	}
	return c.Height() - height + 1, true
}

func medianTimePast(times []uint32) uint32 {
	sorted := slices.Clone(times)
	slices.Sort(sorted)
	return sorted[len(sorted)/2]
}

// state is the context a successor of one retained height is checked in.
type state struct {
	height      uint32
	hash        Hash
	bits, time  uint32
	periodStart uint32
	times       []uint32
}

// stateAt rebuilds the context after a retained height. A period that
// starts before the checkpoint is the checkpoint's own period.
func (c *Chain) stateAt(height uint32) state {
	e := c.entries[height-c.base]
	s := state{height: height, hash: e.hash, bits: e.bits, time: e.time, periodStart: c.basePeriod}
	if start := height - height%c.params.RetargetInterval(); start >= c.base {
		s.periodStart = c.entries[start-c.base].time
	}
	// Counting avoids wrapping when height is 2^32-1.
	span := min(height, medianTimeSpan-1)
	for back := span; ; back-- {
		h := height - back
		if h >= c.base {
			s.times = append(s.times, c.entries[h-c.base].time)
		} else {
			s.times = append(s.times, c.prior[len(c.prior)-int(c.base-h)])
		}
		if back == 0 {
			break
		}
	}
	return s
}

// verify checks headers as consecutive successors of s without changing the
// chain. offset maps a failure back to the caller's slice index.
func (c *Chain) verify(s state, headers []Header, offset int) ([]entry, *big.Int, error) {
	interval := c.params.RetargetInterval()
	retained := int(s.height-c.base) + 1
	// Grow with verified headers rather than reserving for the whole batch
	// before its first header is checked.
	added := make([]entry, 0, min(len(headers), MaxChainLength-retained, int(interval)))
	work := new(big.Int)
	for i, h := range headers {
		if retained+len(added) >= MaxChainLength || s.height == math.MaxUint32 {
			return nil, nil, &ExtendError{Index: offset + i, Height: s.height, Err: ErrChainLength}
		}
		height := s.height + 1
		fail := func(err error) error { return &ExtendError{Index: offset + i, Height: height, Err: err} }
		if h.PrevBlock != s.hash {
			return nil, nil, fail(ErrLinkage)
		}
		hash := h.BlockHash()
		if err := c.params.CheckProofOfWork(hash, h.Bits); err != nil {
			return nil, nil, fail(err)
		}
		expected := s.bits
		if height%interval == 0 {
			next, err := c.params.NextWorkRequired(s.bits, int64(s.time), int64(s.periodStart))
			if err != nil {
				return nil, nil, fail(err)
			}
			expected = next
		}
		if h.Bits != expected {
			return nil, nil, fail(fmt.Errorf("%w: got 0x%08x, want 0x%08x", ErrDifficulty, h.Bits, expected))
		}
		if h.Time <= medianTimePast(s.times) {
			return nil, nil, fail(ErrTimeTooOld)
		}
		if h.Version < c.params.MinimumVersion(height) {
			return nil, nil, fail(fmt.Errorf("%w: 0x%08x", ErrVersion, uint32(h.Version)))
		}
		blockWork, err := c.params.BlockWork(h.Bits)
		if err != nil {
			return nil, nil, fail(err)
		}
		work.Add(work, blockWork)
		if height%interval == 0 {
			s.periodStart = h.Time
		}
		if len(s.times) == medianTimeSpan {
			s.times = s.times[1:]
		}
		s.times = append(s.times, h.Time)
		s.height, s.hash, s.bits, s.time = height, hash, h.Bits, h.Time
		added = append(added, entry{hash: hash, time: h.Time, bits: h.Bits})
	}
	return added, work, nil
}

// Extend verifies headers as consecutive successors of the tip and appends
// them only if every header passes. It applies the consensus header rules
// that do not depend on a local clock; see CheckNotFuture for that rule.
func (c *Chain) Extend(headers []Header) error {
	added, work, err := c.verify(c.stateAt(c.Height()), headers, 0)
	if err != nil {
		return err
	}
	c.adopt(c.Height(), added, work, headers, new(big.Int))
	return nil
}

// ConnectResult relates a verified branch to the active chain.
type ConnectResult struct {
	// ForkHeight is the last height the branch shares with the active chain.
	ForkHeight uint32
	// Connected counts branch headers that became active after ForkHeight.
	Connected int
	// Disconnected counts previously active headers the branch replaced.
	Disconnected int
	// Adopted reports that every submitted header is now active. It is
	// false when a valid branch has no more work than the headers it would
	// replace; Bitcoin Core then keeps the first-seen chain.
	Adopted bool
}

// Connect verifies headers as a branch from any retained height and makes
// it active only if it has strictly more work than the active headers it
// replaces. headers[0] must link to a retained hash; headers already active
// are skipped. A branch that fails a rule returns an error and changes
// nothing. Callers with a clock apply CheckNotFuture to each header first.
//
// A valid branch that is not adopted is not retained either. Its headers
// cannot be extended by a later call, because they are no longer known as
// parents. To try such a branch again with more headers, buffer it and
// resubmit it from its fork point.
func (c *Chain) Connect(headers []Header) (ConnectResult, error) {
	if len(headers) == 0 {
		return ConnectResult{ForkHeight: c.Height(), Adopted: true}, nil
	}
	fork, ok := c.heightOf(headers[0].PrevBlock)
	if !ok {
		return ConnectResult{}, fmt.Errorf("%w: parent %s is not retained", ErrLinkage, headers[0].PrevBlock)
	}
	skip := 0
	for skip < len(headers) && fork < c.Height() && headers[skip].BlockHash() == c.entries[fork+1-c.base].hash {
		fork, skip = fork+1, skip+1
	}
	result := ConnectResult{ForkHeight: fork, Adopted: true}
	branch := headers[skip:]
	if len(branch) == 0 {
		return result, nil
	}
	added, work, err := c.verify(c.stateAt(fork), branch, skip)
	if err != nil {
		return ConnectResult{}, err
	}
	replaced, err := c.workAfter(fork)
	if err != nil {
		return ConnectResult{}, err
	}
	if work.Cmp(replaced) <= 0 {
		result.Adopted = false
		return result, nil
	}
	result.Connected, result.Disconnected = len(added), int(c.Height()-fork)
	c.adopt(fork, added, work, branch, replaced)
	return result, nil
}

// heightOf finds a retained hash, searching from the tip.
func (c *Chain) heightOf(hash Hash) (uint32, bool) {
	for i := len(c.entries) - 1; i >= 0; i-- {
		if c.entries[i].hash == hash {
			return c.base + uint32(i), true
		}
	}
	return 0, false
}

// workAfter sums the work of active headers above height.
func (c *Chain) workAfter(height uint32) (*big.Int, error) {
	total := new(big.Int)
	for _, e := range c.entries[height-c.base+1:] {
		work, err := c.params.BlockWork(e.bits)
		if err != nil {
			return nil, err
		}
		total.Add(total, work)
	}
	return total, nil
}

// adopt replaces the active headers above fork with a verified branch.
func (c *Chain) adopt(fork uint32, added []entry, work *big.Int, branch []Header, replaced *big.Int) {
	if len(added) == 0 {
		return
	}
	c.entries = append(c.entries[:fork-c.base+1], added...)
	c.work = new(big.Int).Add(new(big.Int).Sub(c.work, replaced), work)
	c.tip = branch[len(branch)-1]
}
