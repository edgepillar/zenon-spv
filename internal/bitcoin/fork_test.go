// SPDX-License-Identifier: MIT

package bitcoin

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"testing"
)

// testBits is the canonical encoding of testParams' limit, as on regtest.
const testBits = 0x207fffff

// testParams is a regtest-like profile. Its 2^255 limit makes proof of work
// trivial and its four-block interval retargets within short branches.
func testParams() *Params {
	return &Params{
		name:           "test",
		powLimit:       new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(1)),
		targetTimespan: 4 * 600,
		targetSpacing:  600,
	}
}

func mine(t *testing.T, p *Params, h Header) Header {
	t.Helper()
	for nonce := uint32(0); ; nonce++ {
		h.Nonce = nonce
		if p.CheckProofOfWork(h.BlockHash(), h.Bits) == nil {
			return h
		}
		if nonce == math.MaxUint32 {
			t.Fatal("no nonce meets the target")
		}
	}
}

// forkCheckpoint is a test-profile checkpoint at height 10, inside the
// period that starts at height 8.
func forkCheckpoint(t *testing.T, p *Params) Checkpoint {
	t.Helper()
	const t0 = 1_700_000_000
	header := mine(t, p, Header{
		Version: 4, PrevBlock: DoubleSHA256([]byte("parent")),
		MerkleRoot: DoubleSHA256([]byte("checkpoint")), Time: t0, Bits: testBits,
	})
	cp := Checkpoint{Height: 10, Header: header, PeriodStartTime: t0 - 2*600}
	for h := uint32(0); h < 10; h++ {
		cp.PriorTimes = append(cp.PriorTimes, t0-(10-h)*600)
	}
	return cp
}

// grow mines n valid successors of the active header at height, spaced by
// spacing seconds and tagged so that branches differ.
func grow(t *testing.T, c *Chain, height uint32, n int, spacing uint32, tag string) []Header {
	t.Helper()
	s := c.stateAt(height)
	interval := c.params.RetargetInterval()
	var out []Header
	for i := range n {
		next, bits := s.height+1, s.bits
		if next%interval == 0 {
			var err error
			if bits, err = c.params.NextWorkRequired(s.bits, int64(s.time), int64(s.periodStart)); err != nil {
				t.Fatal(err)
			}
		}
		h := mine(t, c.params, Header{
			Version: 4, PrevBlock: s.hash, MerkleRoot: DoubleSHA256(fmt.Appendf(nil, "%s-%d", tag, i)),
			Time: s.time + spacing, Bits: bits,
		})
		if next%interval == 0 {
			s.periodStart = h.Time
		}
		s.height, s.hash, s.bits, s.time = next, h.BlockHash(), bits, h.Time
		out = append(out, h)
	}
	return out
}

func branchWork(t *testing.T, p *Params, headers []Header) *big.Int {
	t.Helper()
	total := new(big.Int)
	for _, h := range headers {
		work, err := p.BlockWork(h.Bits)
		if err != nil {
			t.Fatal(err)
		}
		total.Add(total, work)
	}
	return total
}

// forkedChain returns an active chain through height 16 and its headers.
func forkedChain(t *testing.T) (*Chain, []Header) {
	t.Helper()
	p := testParams()
	c := newChain(t, p, forkCheckpoint(t, p))
	active := grow(t, c, 10, 6, 600, "active")
	if err := c.Extend(active); err != nil {
		t.Fatal(err)
	}
	return c, active
}

type chainSnapshot struct {
	height uint32
	tip    Hash
	work   string
	mtp    uint32
}

func snapshot(c *Chain) chainSnapshot {
	_, tip := c.Tip()
	return chainSnapshot{c.Height(), tip, c.Work().String(), c.MedianTimePast()}
}

func TestConnectAdoptsMoreWork(t *testing.T) {
	c, active := forkedChain(t)
	branch := grow(t, c, 12, 5, 600, "longer")
	got, err := c.Connect(branch)
	if err != nil {
		t.Fatal(err)
	}
	if want := (ConnectResult{ForkHeight: 12, Connected: 5, Disconnected: 4, Adopted: true}); got != want {
		t.Fatalf("Connect = %+v, want %+v", got, want)
	}
	if _, tip := c.Tip(); c.Height() != 17 || tip != branch[4].BlockHash() {
		t.Fatalf("tip = %d %s", c.Height(), tip)
	}
	if _, ok := c.Confirmations(13, active[2].BlockHash()); ok {
		t.Error("a replaced header is still active")
	}
	if want := branchWork(t, c.params, append(active[:2:2], branch...)); c.Work().Cmp(want) != 0 {
		t.Errorf("Work = %s, want %s", c.Work(), want)
	}
	// The replaced branch is now lighter and stays inactive.
	if got, err := c.Connect(active[2:]); err != nil || got.Adopted {
		t.Errorf("reconnecting the lighter branch: %+v, %v", got, err)
	}
}

func TestConnectKeepsFirstSeenWithoutMoreWork(t *testing.T) {
	for name, n := range map[string]int{"equal work": 4, "less work": 2} {
		t.Run(name, func(t *testing.T) {
			c, _ := forkedChain(t)
			before := snapshot(c)
			got, err := c.Connect(grow(t, c, 12, n, 600, "rival"))
			if err != nil {
				t.Fatal(err)
			}
			if want := (ConnectResult{ForkHeight: 12}); got != want {
				t.Errorf("Connect = %+v, want %+v", got, want)
			}
			if snapshot(c) != before {
				t.Error("an unadopted branch changed the chain")
			}
		})
	}
}

// Work, not length, selects the branch: faster blocks before the height-16
// retarget give the shorter branch a four times lower target.
func TestConnectWeighsWorkNotLength(t *testing.T) {
	p := testParams()
	c := newChain(t, p, forkCheckpoint(t, p))
	active := grow(t, c, 10, 8, 600, "active")
	if err := c.Extend(active); err != nil {
		t.Fatal(err)
	}
	branch := grow(t, c, 12, 5, 150, "faster")
	if len(branch) >= int(c.Height()-12) {
		t.Fatal("the branch must be shorter than the suffix it replaces")
	}
	if branchWork(t, p, branch).Cmp(branchWork(t, p, active[2:])) <= 0 {
		t.Fatal("the shorter branch must carry more work")
	}
	got, err := c.Connect(branch)
	if err != nil || !got.Adopted || got.Disconnected != 6 {
		t.Fatalf("Connect = %+v, %v", got, err)
	}
}

// A reorganization must leave exactly the state that verifying the winning
// branch from the checkpoint produces, including retarget and MTP context.
func TestReorganizationMatchesLinearVerification(t *testing.T) {
	p := testParams()
	cp := forkCheckpoint(t, p)
	c := newChain(t, p, cp)
	active := grow(t, c, 10, 6, 600, "active")
	if err := c.Extend(active); err != nil {
		t.Fatal(err)
	}
	for _, fork := range []uint32{10, 11, 12, 13} {
		branch := grow(t, c, fork, 9, 300, fmt.Sprintf("fork-%d", fork))
		if got, err := c.Connect(branch); err != nil || !got.Adopted {
			t.Fatalf("fork at %d: %+v, %v", fork, got, err)
		}
		linear := newChain(t, p, cp)
		winning := make([]Header, 0, c.Height()-10)
		for h := uint32(11); h <= fork; h++ {
			winning = append(winning, activeHeader(t, c, active, h))
		}
		if err := linear.Extend(append(winning, branch...)); err != nil {
			t.Fatalf("fork at %d: linear verification: %v", fork, err)
		}
		if snapshot(linear) != snapshot(c) {
			t.Fatalf("fork at %d: reorganized %+v, linear %+v", fork, snapshot(c), snapshot(linear))
		}
		active = append(winning, branch...)
	}
}

// activeHeader returns the submitted header that is active at height.
func activeHeader(t *testing.T, c *Chain, headers []Header, height uint32) Header {
	t.Helper()
	want, _ := c.HashAt(height)
	for _, h := range headers {
		if h.BlockHash() == want {
			return h
		}
	}
	t.Fatalf("no submitted header is active at height %d", height)
	return Header{}
}

func TestEmptySubmissionsChangeNothing(t *testing.T) {
	c, _ := forkedChain(t)
	before := snapshot(c)
	if err := c.Extend(nil); err != nil {
		t.Fatal(err)
	}
	if got, err := c.Connect(nil); err != nil || got != (ConnectResult{ForkHeight: 16, Adopted: true}) {
		t.Fatalf("Connect(nil) = %+v, %v", got, err)
	}
	if snapshot(c) != before {
		t.Fatal("an empty submission changed the chain")
	}
}

func TestConnectSkipsActiveHeaders(t *testing.T) {
	c, active := forkedChain(t)
	before := snapshot(c)
	if got, err := c.Connect(active[1:4]); err != nil || got != (ConnectResult{ForkHeight: 14, Adopted: true}) {
		t.Fatalf("active headers only: %+v, %v", got, err)
	}
	if snapshot(c) != before {
		t.Fatal("resubmitted active headers changed the chain")
	}
	next := grow(t, c, 16, 2, 600, "next")
	got, err := c.Connect(append(active[3:], next...))
	if err != nil || got != (ConnectResult{ForkHeight: 16, Connected: 2, Adopted: true}) {
		t.Fatalf("active prefix with new headers: %+v, %v", got, err)
	}
}

func TestConnectRefusesInvalidBranchUnchanged(t *testing.T) {
	c, _ := forkedChain(t)
	before := snapshot(c)
	branch := grow(t, c, 12, 6, 600, "invalid")
	// The median of heights 5-15 is the checkpoint time. Re-mine so that
	// only the time rule fails.
	branch[3].Time = c.entries[0].time
	branch[3] = mine(t, c.params, branch[3])
	_, err := c.Connect(append([]Header{}, branch...))
	requireExtendError(t, err, 3, 16, ErrTimeTooOld)
	if snapshot(c) != before {
		t.Fatal("a refused branch changed the chain")
	}
	if _, err := c.Connect([]Header{{PrevBlock: DoubleSHA256([]byte("unknown"))}}); !errors.Is(err, ErrLinkage) {
		t.Errorf("unknown parent: got %v, want ErrLinkage", err)
	}
}

func TestConnectIndexesFailuresInTheSubmittedSlice(t *testing.T) {
	c, active := forkedChain(t)
	next := grow(t, c, 16, 2, 600, "next")
	next[1].Bits = testBits
	next[1] = mine(t, c.params, next[1])
	submitted := append(append([]Header{}, active[4:]...), next...)
	_, err := c.Connect(submitted)
	requireExtendError(t, err, 3, 18, ErrDifficulty)
}
