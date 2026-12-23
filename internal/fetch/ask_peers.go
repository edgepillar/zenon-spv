package fetch

import (
	"context"
	"errors"
	"fmt"
	"slices"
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
	left time.Duration   // for all waits in the rest of the run
	next []time.Duration // longest next wait for each peer
}

const usualWait = 10 * time.Second

var errLatePeer = errors.New("no answer in time")

// LimitWaits starts a run of several requests. Each request goes to all peers. When
// it is clear whether there is a quorum, the request still waits for the others,
// because a late answer can disagree. The wait lasts 10 seconds, or as long again
// as it took to get there. After a wait in vain the next one for the same peer lasts
// 1 second, then half a second and so on, until the peer answers in time.
//
// A wait uses at most half of what is left of total. All waits of the run together
// therefore stay below total, whatever the peers do.
func (m *MultiClient) LimitWaits(total time.Duration) {
	m.waits = &waitLimits{left: total, next: slices.Repeat([]time.Duration{usualWait}, len(m.Peers))}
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
			m.waits.next[i] = min(m.waits.next[i], 2*time.Second) / 2
		} else {
			m.waits.next[i] = usualWait
		}
		if !decided.IsZero() || usable < q && usable+len(giveUp) >= q {
			continue // It is clear already, or still depends on the other peers.
		}
		decided = time.Now()
		for j, cancel := range giveUp {
			limit := m.waits.next[j]
			if limit == usualWait {
				limit = max(limit, decided.Sub(started))
			}
			defer time.AfterFunc(min(limit, m.waits.left/2), func() { cancel(errLatePeer) }).Stop()
		}
	}
	if !decided.IsZero() {
		m.waits.left -= time.Since(decided)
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
