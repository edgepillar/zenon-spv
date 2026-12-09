// SPDX-License-Identifier: MIT

package bitcoin

import (
	"errors"
	"fmt"
	"time"
)

// MaxFutureBlockTime is Bitcoin Core's MAX_FUTURE_BLOCK_TIME.
const MaxFutureBlockTime = 2 * time.Hour

var (
	// ErrTimeTooNew reports a time beyond the caller's local-clock limit.
	ErrTimeTooNew = errors.New("bitcoin: header time is too far in the future")
	// ErrStaleTip reports a tip older than the caller's freshness bound.
	ErrStaleTip = errors.New("bitcoin: tip is older than the freshness bound")
	// ErrNotActive reports a block absent from the active chain.
	ErrNotActive = errors.New("bitcoin: block is not in the active chain")
)

// CheckNotFuture applies Bitcoin Core's local-clock "time-too-new" rule. It
// depends on the caller's adjusted time, so Extend and Connect omit it.
func CheckNotFuture(h Header, now time.Time) error {
	if int64(h.Time) > now.Unix()+int64(MaxFutureBlockTime/time.Second) {
		return ErrTimeTooNew
	}
	return nil
}

// CheckTipFresh refuses a tip more than maxAge older than now, or beyond the
// future limit. A peer can withhold newer headers, so depth under a stale tip
// does not show that a branch is still the most-work chain. maxAge must be
// positive; the caller selects it from its own threat model.
func (c *Chain) CheckTipFresh(now time.Time, maxAge time.Duration) error {
	if maxAge <= 0 {
		return fmt.Errorf("bitcoin: freshness bound %v must be positive", maxAge)
	}
	if err := CheckNotFuture(c.tip, now); err != nil {
		return err
	}
	if int64(c.tip.Time) < now.Add(-maxAge).Unix() {
		return fmt.Errorf("%w: tip time %d, now %d, bound %v", ErrStaleTip, c.tip.Time, now.Unix(), maxAge)
	}
	return nil
}

// Burial returns the confirmations of hash at height under a fresh tip. It
// reports depth only; the consuming protocol selects the depth it requires.
func (c *Chain) Burial(height uint32, hash Hash, now time.Time, maxAge time.Duration) (uint32, error) {
	if err := c.CheckTipFresh(now, maxAge); err != nil {
		return 0, err
	}
	confirmations, ok := c.Confirmations(height, hash)
	if !ok {
		return 0, fmt.Errorf("%w: %s at height %d", ErrNotActive, hash, height)
	}
	return confirmations, nil
}
