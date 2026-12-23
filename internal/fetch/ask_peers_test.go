package fetch

import (
	"cmp"
	"context"
	"errors"
	"math"
	"math/rand/v2"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// reply is how a peer behaves for one request: it ends after a time, with or
// without an error. A silent peer ends only when its request is given up.
type reply struct {
	after time.Duration
	err   error
	deaf  bool // ends only after this time, like the decoding of an answer
}

const silent = 24 * time.Hour

var errBroken = errors.New("http 502")

func after(seconds ...float64) (replies []reply) {
	for _, s := range seconds {
		replies = append(replies, reply{after: time.Duration(math.Round(s * 1e9))})
	}
	return replies
}

// askInTurn sends requests to peers with these replies, the last of which repeats.
// It returns the time and the number of usable answers of each request.
func askInTurn(t *testing.T, peers [][]reply, quorum int, waits time.Duration, requests int) (took []time.Duration, usable []int) {
	mc := NewMultiClient(make([]string, len(peers)))
	mc.LimitWaits(waits)
	for n := range requests {
		start := time.Now()
		results := askPeers(t.Context(), mc, quorum, func(ctx context.Context, p *Client) (int, error) {
			replies := peers[slices.Index(mc.Peers, p)]
			r := replies[min(n, len(replies)-1)]
			if r.deaf {
				time.Sleep(r.after)
				return 0, r.err
			}
			select {
			case <-time.After(r.after):
				return 0, r.err
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		})
		took = append(took, time.Since(start))
		usable = append(usable, 0)
		for _, a := range results {
			if a.err == nil {
				usable[n]++
			}
		}
	}
	return took, usable
}

// These cases run on a synthetic clock, so the times are exact.
func TestWaitForPeersThatCannotChangeTheQuorum(t *testing.T) {
	const second = time.Second
	hostDown := []reply{{after: connectLimit, err: os.ErrDeadlineExceeded}}
	for name, tc := range map[string]struct {
		peers  [][]reply
		quorum int
		waits  time.Duration // of LimitWaits
		took   []float64     // seconds for each request
		usable []int         // answers to each request
	}{
		"a late answer counts": {
			[][]reply{after(1), after(1), after(6)}, 2, 30 * second, []float64{6, 6}, []int{3, 3}},
		"a long request is followed by a long wait": {
			[][]reply{after(80), after(80), after(99, 101)}, 2, 150 * second, []float64{99, 100}, []int{3, 2}},
		"slow peers keep their time until there is a quorum": {
			[][]reply{after(1), after(28), after(29)}, 2, 15 * second, []float64{29}, []int{3}},
		"a silent peer gets a second again after 1, 2, 4, 8 requests": {
			[][]reply{after(1), after(1), {{after: silent}}}, 2, 30 * second,
			[]float64{11, 2, 2, 1.25, 2, 1.25, 1.25, 1.25, 2, 1.25}, []int{2, 2, 2, 2, 2, 2, 2, 2, 2, 2}},
		"and the usual time when it has answered": {
			[][]reply{after(1), after(1), {{after: silent}, {after: second}, {after: silent}}}, 2, 30 * second, []float64{11, 1, 11}, []int{2, 3, 2}},
		"a peer that comes back a little slower is heard again": {
			[][]reply{after(0.2), after(0.2), {{after: silent}, {after: silent}, {after: silent}, {after: silent}, {after: silent}, {after: silent}, {after: 300 * time.Millisecond}}},
			2, 60 * second, []float64{10.2, 1.2, 1.2, 0.25, 1.2, 0.25, 0.25, 0.25, 0.3, 0.3}, []int{2, 2, 2, 2, 2, 2, 2, 2, 3, 3}},
		"a late peer gets more time in a long request": {
			[][]reply{after(1, 80), after(1, 80), {{after: silent}, {after: 82 * second}}}, 2, 150 * second, []float64{11, 82}, []int{2, 3}},
		"a host that is down costs no more than a silent one": {
			[][]reply{after(1), after(1), hostDown}, 2, 30 * second, []float64{10, 2, 2, 1.25}, []int{2, 2, 2, 2}},
		"late answers cannot use up the limit": {
			[][]reply{after(1), after(1), after(10)}, 2, 30 * second, []float64{10, 10, 7, 2, 2, 1.25}, []int{3, 3, 2, 2, 2, 2}},
		"nor can several peers in turn": {
			[][]reply{after(1), after(1), {{after: silent}}, {{after: second}, {after: silent}}, {{after: second}, {after: second}, {after: silent}}},
			2, 30 * second, []float64{11, 11, 6, 2}, []int{4, 3, 2, 2}},
		"nor can an answer that takes long to decode": {
			[][]reply{after(1), after(1), {{after: 31 * second, deaf: true}, {after: silent}}}, 2, 30 * second, []float64{31, 8.5}, []int{3, 2}},
		"a peer that the quorum needs is awaited, late before or not": {
			[][]reply{{{after: second}, {err: errBroken}}, {{after: silent}, {after: 20 * second}}}, 1, 30 * second, []float64{11, 20}, []int{1, 1}},
		"an early error costs nothing": {
			[][]reply{after(1), {{err: errBroken}}}, 1, 30 * second, []float64{1, 1}, []int{1, 1}},
		"without a quorum the wait is the same": {
			[][]reply{{{err: errBroken}}, {{after: silent}}}, 2, 15 * second, []float64{7.5}, []int{0}},
		"and ends with the last answer": {
			[][]reply{{{err: errBroken}}, after(3)}, 2, 15 * second, []float64{3}, []int{1}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				took, usable := askInTurn(t, tc.peers, tc.quorum, tc.waits, len(tc.took))
				same := func(d time.Duration, seconds float64) bool { return d == time.Duration(math.Round(seconds*1e9)) }
				if !slices.EqualFunc(took, tc.took, same) || !slices.Equal(usable, tc.usable) {
					t.Errorf("took %v with %v answers, want %v seconds with %v", took, usable, tc.took, tc.usable)
				}
			})
		})
	}
}

// Whatever the peers do, all waits of a run together stay below their limit.
func TestWaitsStayBelowTheirLimit(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for range 300 {
		synctest.Test(t, func(t *testing.T) {
			peers, requests := make([][]reply, 1+random.IntN(5)), 1+random.IntN(40)
			quorum := 1 + random.IntN(len(peers))
			limit := time.Duration(1+random.IntN(60)) * time.Second
			for i := range peers {
				for range requests {
					r := reply{after: time.Duration(random.IntN(20_000)) * time.Millisecond}
					switch random.IntN(5) {
					case 0:
						r.after = silent
					case 1:
						r.err = errBroken
					}
					peers[i] = append(peers[i], r)
				}
			}
			took, _ := askInTurn(t, peers, quorum, limit, requests)
			var waited time.Duration
			for k, d := range took {
				waited += d - decision(peers, k, quorum)
			}
			if waited >= limit {
				t.Errorf("%d peers, quorum %d: waited %s of %s in %d requests", len(peers), quorum, waited, limit, requests)
			}
		})
	}
}

// decision returns when request k has a quorum, or too many errors for one.
func decision(peers [][]reply, k, quorum int) time.Duration {
	replies := make([]reply, len(peers))
	for i := range peers {
		replies[i] = peers[i][k]
	}
	slices.SortFunc(replies, func(a, b reply) int { return cmp.Compare(a.after, b.after) })
	good, bad := 0, 0
	for _, r := range replies {
		if r.err == nil {
			good++
		} else {
			bad++
		}
		if good == quorum || len(peers)-bad < quorum {
			return r.after
		}
	}
	panic("unreachable")
}

// Without a limit, as in the tools that derive trust inputs, every peer is awaited.
func TestAllPeersAreAwaitedWithoutALimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mc := NewMultiClient([]string{"http://a.invalid", "http://b.invalid"})
		for range 3 {
			start := time.Now()
			answers := askPeers(t.Context(), mc, 1, func(_ context.Context, p *Client) (int, error) {
				if p == mc.Peers[1] {
					time.Sleep(29 * time.Second)
				}
				return 1, nil
			})
			if took := time.Since(start); took != 29*time.Second || answers[1].err != nil {
				t.Fatalf("returned after %s: %v", took, answers[1].err)
			}
		}
	})
}

// A longer --timeout is worth a mention only if it could have completed the quorum.
func TestMissedQuorumTellsWhetherTimeWasMissing(t *testing.T) {
	broken, late := errors.New("http 502"), callFailure("post", context.DeadlineExceeded)
	for name, tc := range map[string]struct {
		failures []error
		quorum   int
		want     bool
	}{
		"both out of time":           {[]error{late, late}, 2, true},
		"one of two out of time":     {[]error{nil, late}, 2, true},
		"one broken, one late":       {[]error{broken, late}, 2, false},
		"one broken, one given up":   {[]error{broken, errLatePeer}, 2, false},
		"enough late, one is broken": {[]error{broken, late, nil}, 2, true},
		"all broken":                 {[]error{broken, broken}, 1, false},
	} {
		answers := make([]peerAnswer[int], len(tc.failures))
		for i, err := range tc.failures {
			answers[i] = peerAnswer[int]{label: PeerLabel(i), err: err}
		}
		_, err := usableAnswers(answers, tc.quorum)
		if !errors.Is(err, ErrNotEnoughPeers) || errors.Is(err, context.DeadlineExceeded) != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}
