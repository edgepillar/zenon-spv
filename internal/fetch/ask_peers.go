package fetch

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// peerAnswer is what one peer returned when all peers got the same request.
type peerAnswer[T any] struct {
	label string
	value T
	err   error
}

// waitLimits bounds how long a run of several requests waits for peers that can no
// longer change whether there is a quorum.
type waitLimits struct {
	left time.Duration // for all waits in the rest of the run
	late []int         // by peer: requests since its last answer in time
}

var errLatePeer = errors.New("no answer in time")

// LimitWaits starts a run of several requests. Each request goes to all peers. When
// it is clear whether there is a quorum, the request still waits for the others,
// because a late answer can disagree. The wait lasts 10 seconds, or a quarter of the
// time that it took to get there. After a peer was late, only the 1st, 2nd, 4th, 8th
// ... request waits 1 second for it, until it answers in time.
//
// A wait uses at most half of what is left of total, so all waits of the run
// together stay below total, whatever the peers do. In a run of many requests, a
// peer that is late on purpose can therefore shorten the later waits for all. Only
// the segments of fetch-bundle need so many, and the verifier checks each segment
// against the headers.
func (m *MultiClient) LimitWaits(total time.Duration) {
	m.waits = &waitLimits{left: total, late: make([]int, len(m.Peers))}
}

// next returns how long to wait for a peer after a request that took so long until
// it was clear whether there is a quorum.
func (w *waitLimits) next(peer int, took time.Duration) time.Duration {
	wait := took / 4
	switch late := w.late[peer]; {
	case late == 0:
		wait = max(wait, 10*time.Second)
	case late&(late-1) == 0: // 1, 2, 4, 8, ...
		wait = max(wait, time.Second)
	}
	return min(wait, w.left/2)
}

// LimitRequests starts a run for work that must end after total. One request may use
// all of that time. Half of it is the limit for waits; see LimitWaits.
func (m *MultiClient) LimitRequests(total time.Duration) {
	m.LimitWaits(total / 2)
	for _, p := range m.Peers {
		p.HTTP.Timeout = total
	}
}

// askPeers calls ask for all peers at the same time and returns when every call has
// ended. It ends a call early only as described at LimitWaits.
func askPeers[T any](ctx context.Context, m *MultiClient, q int, ask func(context.Context, *Client) (T, error)) []peerAnswer[T] {
	started := time.Now()
	answers := make([]peerAnswer[T], len(m.Peers))
	ended := make(chan int, len(m.Peers))
	giveUp := make(map[int]context.CancelCauseFunc, len(m.Peers)) // for the calls that have not ended
	for i, p := range m.Peers {
		answers[i].label = PeerLabel(i)
		peerContext, cancel := context.WithCancelCause(ctx)
		giveUp[i] = cancel
		go func() {
			defer cancel(nil)
			answers[i].value, answers[i].err = ask(peerContext, p)
			if answers[i].err != nil && context.Cause(peerContext) == errLatePeer {
				answers[i].err = errLatePeer
			}
			ended <- i
		}()
	}
	usable := 0
	var decided time.Time
	for len(giveUp) > 0 {
		i := <-ended
		delete(giveUp, i)
		err := answers[i].err
		if err == nil {
			usable++
		}
		if m.waits == nil {
			continue
		}
		if err == errLatePeer || timedOut(err) {
			m.waits.late[i]++
		} else {
			m.waits.late[i] = 0
		}
		if !decided.IsZero() || usable < q && usable+len(giveUp) >= q {
			continue // It is clear already, or still depends on the other peers.
		}
		decided = time.Now()
		for j, cancel := range giveUp {
			defer time.AfterFunc(m.waits.next(j, decided.Sub(started)), func() { cancel(errLatePeer) }).Stop()
		}
	}
	if !decided.IsZero() {
		// Decoding an answer that has arrived can take longer than the wait.
		m.waits.left -= min(time.Since(decided), m.waits.left/2)
	}
	return answers
}

// quorumError is an ErrNotEnoughPeers. It is a context.DeadlineExceeded too if the
// peers that used up their time would have completed the quorum.
type quorumError struct {
	text    string
	outTime bool
}

func (e *quorumError) Error() string { return ErrNotEnoughPeers.Error() + ": " + e.text }

func (e *quorumError) Is(target error) bool {
	return target == ErrNotEnoughPeers || e.outTime && target == context.DeadlineExceeded
}

// usableAnswers returns the answers of the peers that did not fail. If there are
// fewer than q, it returns an error that lists the failures.
func usableAnswers[T any](answers []peerAnswer[T], q int) ([]peerAnswer[T], error) {
	usable := make([]peerAnswer[T], 0, len(answers))
	var failures []string
	outOfTime := 0
	for _, a := range answers {
		if a.err == nil {
			usable = append(usable, a)
			continue
		}
		failures = append(failures, fmt.Sprintf("  %s: %v", a.label, a.err))
		if timedOut(a.err) {
			outOfTime++
		}
	}
	if len(usable) < q {
		return nil, &quorumError{
			text: fmt.Sprintf("%d of %d peers usable, quorum %d; errors:\n%s",
				len(usable), len(answers), q, strings.Join(failures, "\n")),
			outTime: len(usable)+outOfTime >= q,
		}
	}
	return usable, nil
}
