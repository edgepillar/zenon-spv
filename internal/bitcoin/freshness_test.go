// SPDX-License-Identifier: MIT

package bitcoin

import (
	"errors"
	"testing"
	"time"
)

func TestCheckTipFresh(t *testing.T) {
	v := loadVectors(t)
	c := newChain(t, MainNet(), v.checkpoint(t, 907190, 905184))
	tip := time.Unix(int64(v.header(t, 907190).Time), 0)
	const bound = 3 * time.Hour
	for name, tc := range map[string]struct {
		now    time.Time
		maxAge time.Duration
		want   error
	}{
		"at the bound":    {tip.Add(bound), bound, nil},
		"past the bound":  {tip.Add(bound + time.Second), bound, ErrStaleTip},
		"two hours ahead": {tip.Add(-MaxFutureBlockTime), bound, nil},
		"further ahead":   {tip.Add(-MaxFutureBlockTime - time.Second), bound, ErrTimeTooNew},
	} {
		if err := c.CheckTipFresh(tc.now, tc.maxAge); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
	for _, bound := range []time.Duration{0, -time.Second} {
		if err := c.CheckTipFresh(tip, bound); err == nil {
			t.Errorf("bound %v must be refused", bound)
		}
	}
}

func TestBurialRequiresAFreshActiveBlock(t *testing.T) {
	v := loadVectors(t)
	c := newChain(t, MainNet(), v.checkpoint(t, 907190, 905184))
	if err := c.Extend(v.headers(t, 907191, 907205)); err != nil {
		t.Fatal(err)
	}
	boundary := v.header(t, 907200).BlockHash()
	now := time.Unix(int64(v.header(t, 907205).Time), 0).Add(time.Hour)
	if got, err := c.Burial(907200, boundary, now, 2*time.Hour); err != nil || got != 6 {
		t.Errorf("Burial = %d, %v; want 6", got, err)
	}
	if _, err := c.Burial(907201, boundary, now, 2*time.Hour); !errors.Is(err, ErrNotActive) {
		t.Errorf("wrong height: got %v, want ErrNotActive", err)
	}
	if _, err := c.Burial(907200, boundary, now.Add(24*time.Hour), 2*time.Hour); !errors.Is(err, ErrStaleTip) {
		t.Errorf("stale tip: got %v, want ErrStaleTip", err)
	}
}
