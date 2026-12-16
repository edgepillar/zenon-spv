// SPDX-License-Identifier: MIT

package bitcoin

import (
	"errors"
	"math"
	"math/big"
	"runtime"
	"slices"
	"testing"
	"time"
)

func newChain(t *testing.T, p *Params, cp Checkpoint) *Chain {
	t.Helper()
	c, err := NewChain(p, cp)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func requireExtendError(t *testing.T, err error, index int, height uint32, want error) {
	t.Helper()
	var e *ExtendError
	if !errors.As(err, &e) || e.Index != index || e.Height != height || !errors.Is(err, want) {
		t.Fatalf("got %v, want %v at index %d, height %d", err, want, index, height)
	}
}

func TestChainExtendsFromGenesis(t *testing.T) {
	v := loadVectors(t)
	c := newChain(t, MainNet(), v.checkpoint(t, 0, 0))
	if err := c.Extend(v.headers(t, 1, 2)); err != nil {
		t.Fatal(err)
	}
	if _, tip := c.Tip(); c.Height() != 2 || tip != v.header(t, 2).BlockHash() {
		t.Fatalf("tip = %d %s", c.Height(), tip)
	}
	if got, ok := c.Confirmations(1, v.header(t, 1).BlockHash()); !ok || got != 2 {
		t.Errorf("Confirmations(1) = %d, %v; want 2", got, ok)
	}
	if _, ok := c.Confirmations(1, v.header(t, 2).BlockHash()); ok {
		t.Error("a different hash at height 1 must not be confirmed")
	}
	if _, ok := c.HashAt(3); ok {
		t.Error("height 3 is beyond the tip")
	}
	if c.Work().Cmp(big.NewInt(2*0x100010001)) != 0 {
		t.Errorf("Work = %x, want two genesis-difficulty blocks", c.Work())
	}
}

func TestChainCrossesRetargetBoundaries(t *testing.T) {
	v := loadVectors(t)
	for _, tc := range []struct {
		name                                 string
		anchor, periodStart, boundary, tipAt uint32
		bitsBefore, bitsAfter                uint32
	}{
		{"first adjustment", 32245, 30240, 32256, 32260, 0x1d00ffff, 0x1d00d86a},
		{"2025 adjustment", 907190, 905184, 907200, 907205, 0x17023aa6, 0x1702349e},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if v.header(t, tc.boundary-1).Bits != tc.bitsBefore || v.header(t, tc.boundary).Bits != tc.bitsAfter {
				t.Fatal("fixture does not change difficulty at the selected boundary")
			}
			c := newChain(t, MainNet(), v.checkpoint(t, tc.anchor, tc.periodStart))
			if err := c.Extend(v.headers(t, tc.anchor+1, tc.tipAt)); err != nil {
				t.Fatal(err)
			}
			if _, tip := c.Tip(); c.Height() != tc.tipAt || tip != v.header(t, tc.tipAt).BlockHash() {
				t.Fatalf("tip = %d %s", c.Height(), tip)
			}
			got, ok := c.Confirmations(tc.boundary, v.header(t, tc.boundary).BlockHash())
			if !ok || got != tc.tipAt-tc.boundary+1 {
				t.Errorf("Confirmations(%d) = %d, %v", tc.boundary, got, ok)
			}
		})
	}
}

func TestExtendFailureLeavesChainUnchanged(t *testing.T) {
	v := loadVectors(t)
	c := newChain(t, MainNet(), v.checkpoint(t, 32245, 30240))
	if err := c.Extend(v.headers(t, 32246, 32250)); err != nil {
		t.Fatal(err)
	}
	header, tip := c.Tip()
	work, mtp := c.Work(), c.MedianTimePast()
	batch := v.headers(t, 32251, 32260)
	batch[6].Nonce++
	requireExtendError(t, c.Extend(batch), 6, 32257, ErrProofOfWork)
	gotHeader, gotTip := c.Tip()
	if c.Height() != 32250 || gotHeader != header || gotTip != tip || c.Work().Cmp(work) != 0 || c.MedianTimePast() != mtp {
		t.Fatal("a failed batch changed the chain")
	}
	if _, ok := c.HashAt(32251); ok {
		t.Fatal("a failed batch retained a hash")
	}
	if err := c.Extend(v.headers(t, 32251, 32260)); err != nil {
		t.Fatalf("the intact batch must still extend: %v", err)
	}
}

func TestExtendRefusesBrokenLinkage(t *testing.T) {
	v := loadVectors(t)
	c := newChain(t, MainNet(), v.checkpoint(t, 32245, 30240))
	batch := []Header{v.header(t, 32246), v.header(t, 32248)}
	requireExtendError(t, c.Extend(batch), 1, 32247, ErrLinkage)
}

func TestRetargetBindsTheCheckpointPeriod(t *testing.T) {
	v := loadVectors(t)
	cp := v.checkpoint(t, 32245, 30240)
	// A longer recorded period lowers the required difficulty to the limit.
	cp.PeriodStartTime -= 1_000_000
	c := newChain(t, MainNet(), cp)
	requireExtendError(t, c.Extend(v.headers(t, 32246, 32260)), 10, 32256, ErrDifficulty)
}

func TestExtendRefusesTimeNotAfterMedian(t *testing.T) {
	v := loadVectors(t)
	cp := v.checkpoint(t, 32245, 30240)
	next := v.header(t, 32246)
	for i := range cp.PriorTimes {
		cp.PriorTimes[i] = next.Time
	}
	c := newChain(t, MainNet(), cp)
	requireExtendError(t, c.Extend([]Header{next}), 0, 32246, ErrTimeTooOld)
}

func TestExtendEnforcesVersionFloor(t *testing.T) {
	v := loadVectors(t)
	p := *MainNet()
	p.bip34Height = 32246
	c := newChain(t, &p, v.checkpoint(t, 32245, 30240))
	requireExtendError(t, c.Extend(v.headers(t, 32246, 32246)), 0, 32246, ErrVersion)
}

func TestExtendStopsAtTheHeightLimit(t *testing.T) {
	v := loadVectors(t)
	cp := v.checkpoint(t, 907190, 905184)
	cp.Height = math.MaxUint32
	c := newChain(t, MainNet(), cp)
	err := c.Extend(v.headers(t, 907191, 907191))
	requireExtendError(t, err, 0, math.MaxUint32, ErrChainLength)
	if want := "bitcoin: header 0 at height 4294967295: " + ErrChainLength.Error(); err.Error() != want {
		t.Errorf("Error() = %q, want %q", err.Error(), want)
	}
	if MainNet().Name() != "mainnet" || MainNet().RetargetInterval() != 2016 {
		t.Error("unexpected mainnet parameters")
	}
}

func TestNewChainRefusesInconsistentCheckpoints(t *testing.T) {
	v := loadVectors(t)
	valid := v.checkpoint(t, 32245, 30240)
	for name, mutate := range map[string]func(*Checkpoint){
		"prior times":    func(cp *Checkpoint) { cp.PriorTimes = cp.PriorTimes[1:] },
		"proof of work":  func(cp *Checkpoint) { cp.Header.Nonce++ },
		"above limit":    func(cp *Checkpoint) { cp.Header.Bits = 0x1d01ffff },
		"version floor":  func(cp *Checkpoint) { cp.Height = 400000 },
		"retarget start": func(cp *Checkpoint) { cp.Height = 32256 },
		"genesis parent": func(cp *Checkpoint) { cp.Height, cp.PriorTimes, cp.PeriodStartTime = 0, nil, cp.Header.Time },
	} {
		cp := valid
		cp.PriorTimes = slices.Clone(valid.PriorTimes)
		mutate(&cp)
		if _, err := NewChain(MainNet(), cp); !errors.Is(err, ErrCheckpoint) {
			t.Errorf("%s: got %v, want ErrCheckpoint", name, err)
		}
	}
	if _, err := NewChain(nil, valid); !errors.Is(err, ErrCheckpoint) {
		t.Errorf("nil parameters: got %v, want ErrCheckpoint", err)
	}
}

func TestMedianTimePast(t *testing.T) {
	for _, tc := range []struct {
		times []uint32
		want  uint32
	}{
		{[]uint32{5}, 5},
		{[]uint32{3, 1, 2}, 2},
		{[]uint32{4, 1, 3, 2}, 3},
		{[]uint32{11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}, 6},
	} {
		input := slices.Clone(tc.times)
		if got := medianTimePast(input); got != tc.want || !slices.Equal(input, tc.times) {
			t.Errorf("medianTimePast(%v) = %d, want %d without reordering", tc.times, got, tc.want)
		}
	}
}

func TestCheckNotFuture(t *testing.T) {
	h := Header{Time: 1_000_000}
	if err := CheckNotFuture(h, time.Unix(1_000_000-7200, 0)); err != nil {
		t.Errorf("exactly two hours ahead: %v", err)
	}
	if err := CheckNotFuture(h, time.Unix(1_000_000-7201, 0)); !errors.Is(err, ErrTimeTooNew) {
		t.Errorf("beyond two hours: got %v, want ErrTimeTooNew", err)
	}
}

// A batch whose first header fails must not reserve memory for all of it.
func TestExtendRefusesBeforeReservingTheBatch(t *testing.T) {
	v := loadVectors(t)
	c := newChain(t, MainNet(), v.checkpoint(t, 907190, 905184))
	headers := make([]Header, 200_000)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := c.Extend(headers)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrLinkage) {
		t.Fatalf("got %v, want ErrLinkage", err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
		t.Errorf("refusing the first header allocated %d bytes", allocated)
	}
}
