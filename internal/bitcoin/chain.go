// SPDX-License-Identifier: MIT

package bitcoin

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
	"time"
)

const (
	// medianTimeSpan is Bitcoin Core's CBlockIndex::nMedianTimeSpan.
	medianTimeSpan = 11
	// MaxFutureBlockTime is Bitcoin Core's MAX_FUTURE_BLOCK_TIME.
	MaxFutureBlockTime = 2 * time.Hour
	// MaxChainLength bounds the headers one Chain retains after its
	// checkpoint: about twenty years of blocks, or 32 MiB of hashes.
	MaxChainLength = 1 << 20
)

var (
	// ErrCheckpoint reports an internally inconsistent checkpoint.
	ErrCheckpoint = errors.New("bitcoin: invalid checkpoint")
	// ErrLinkage reports a header that does not extend the current tip.
	ErrLinkage = errors.New("bitcoin: header does not extend the tip")
	// ErrDifficulty reports nBits other than the required value.
	ErrDifficulty = errors.New("bitcoin: unexpected difficulty bits")
	// ErrTimeTooOld reports a time not above the median time past.
	ErrTimeTooOld = errors.New("bitcoin: header time is not after the median time past")
	// ErrTimeTooNew reports a time beyond the caller's local-clock limit.
	ErrTimeTooNew = errors.New("bitcoin: header time is too far in the future")
	// ErrVersion reports a version below an active buried deployment's floor.
	ErrVersion = errors.New("bitcoin: obsolete header version")
	// ErrChainLength reports an extension beyond MaxChainLength.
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

// ExtendError identifies the first header in a batch that failed. Height is
// the height that header would occupy, or the tip height for ErrChainLength.
// The chain is unchanged whenever Extend returns an error.
type ExtendError struct {
	Index  int
	Height uint32
	Err    error
}

func (e *ExtendError) Error() string {
	return fmt.Sprintf("bitcoin: header %d at height %d: %v", e.Index, e.Height, e.Err)
}

func (e *ExtendError) Unwrap() error { return e.Err }

// Chain is a header chain verified from a Checkpoint. It is not safe for
// concurrent use. Work counts only headers after the checkpoint, so it
// compares branches that share that checkpoint.
type Chain struct {
	params      *Params
	base        uint32
	hashes      []Hash
	tip         Header
	periodStart uint32
	times       []uint32
	work        *big.Int
}

// NewChain checks the checkpoint's internal consistency and proof of work.
// It cannot check that the checkpoint belongs to the most-work chain.
func NewChain(p *Params, cp Checkpoint) (*Chain, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: parameters are required", ErrCheckpoint)
	}
	interval := p.RetargetInterval()
	switch {
	case len(cp.PriorTimes) != int(min(cp.Height, medianTimeSpan-1)):
		return nil, fmt.Errorf("%w: need %d prior times, got %d", ErrCheckpoint,
			min(cp.Height, medianTimeSpan-1), len(cp.PriorTimes))
	case cp.Height%interval == 0 && cp.PeriodStartTime != cp.Header.Time:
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
	times := make([]uint32, 0, medianTimeSpan)
	times = append(times, cp.PriorTimes...)
	times = append(times, cp.Header.Time)
	return &Chain{
		params:      p,
		base:        cp.Height,
		hashes:      []Hash{hash},
		tip:         cp.Header,
		periodStart: cp.PeriodStartTime,
		times:       times,
		work:        new(big.Int),
	}, nil
}

func (h Hash) isZero() bool { return h == Hash{} }

// Height returns the tip height.
func (c *Chain) Height() uint32 { return c.base + uint32(len(c.hashes)-1) }

// Tip returns the tip header and its hash.
func (c *Chain) Tip() (Header, Hash) { return c.tip, c.hashes[len(c.hashes)-1] }

// Work returns a copy of the cumulative work of headers after the checkpoint.
func (c *Chain) Work() *big.Int { return new(big.Int).Set(c.work) }

// MedianTimePast returns the median of the tip and up to ten prior times.
func (c *Chain) MedianTimePast() uint32 { return medianTimePast(c.times) }

// HashAt returns the verified hash at height, if retained.
func (c *Chain) HashAt(height uint32) (Hash, bool) {
	if height < c.base || height > c.Height() {
		return Hash{}, false
	}
	return c.hashes[height-c.base], true
}

// Confirmations returns the tip-relative depth of hash at height: one for
// the tip itself. It is false when the chain does not contain that hash.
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

// Extend verifies headers as consecutive successors of the tip and appends
// them only if every header passes. It applies the consensus header rules
// that do not depend on a local clock; see CheckNotFuture for that rule.
func (c *Chain) Extend(headers []Header) error {
	interval := c.params.RetargetInterval()
	tip, tipHash := c.Tip()
	height := c.Height()
	periodStart := c.periodStart
	times := slices.Clone(c.times)
	work := new(big.Int).Set(c.work)
	added := make([]Hash, 0, min(len(headers), MaxChainLength-len(c.hashes)))
	for i, h := range headers {
		if len(c.hashes)+len(added) >= MaxChainLength || height == math.MaxUint32 {
			return &ExtendError{Index: i, Height: height, Err: ErrChainLength}
		}
		height++
		fail := func(err error) error { return &ExtendError{Index: i, Height: height, Err: err} }
		if h.PrevBlock != tipHash {
			return fail(ErrLinkage)
		}
		hash := h.BlockHash()
		if err := c.params.CheckProofOfWork(hash, h.Bits); err != nil {
			return fail(err)
		}
		expected := tip.Bits
		if height%interval == 0 {
			next, err := c.params.NextWorkRequired(tip.Bits, int64(tip.Time), int64(periodStart))
			if err != nil {
				return fail(err)
			}
			expected = next
		}
		if h.Bits != expected {
			return fail(fmt.Errorf("%w: got 0x%08x, want 0x%08x", ErrDifficulty, h.Bits, expected))
		}
		if h.Time <= medianTimePast(times) {
			return fail(ErrTimeTooOld)
		}
		if h.Version < c.params.MinimumVersion(height) {
			return fail(fmt.Errorf("%w: 0x%08x", ErrVersion, uint32(h.Version)))
		}
		blockWork, err := c.params.BlockWork(h.Bits)
		if err != nil {
			return fail(err)
		}
		work.Add(work, blockWork)
		if height%interval == 0 {
			periodStart = h.Time
		}
		if len(times) == medianTimeSpan {
			times = times[1:]
		}
		times = append(times, h.Time)
		added = append(added, hash)
		tip, tipHash = h, hash
	}
	c.hashes = append(c.hashes, added...)
	c.tip, c.periodStart, c.times, c.work = tip, periodStart, times, work
	return nil
}

// CheckNotFuture applies Bitcoin Core's local-clock "time-too-new" rule. It
// depends on the caller's adjusted time, so Extend does not apply it.
func CheckNotFuture(h Header, now time.Time) error {
	if int64(h.Time) > now.Unix()+int64(MaxFutureBlockTime/time.Second) {
		return ErrTimeTooNew
	}
	return nil
}
