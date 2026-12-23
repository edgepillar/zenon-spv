package fetch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/edgepillar/zenon-spv/internal/chain"
)

// ErrPeerDisagreement signals that two or more peers returned
// internally consistent but mutually inconsistent answers for the same
// query — the spec's REFUSED-on-disagreement signal
// (zenon-spv-vault/spec/spv-implementation-guide.md §9.1).
var ErrPeerDisagreement = errors.New("peers disagree (suspected isolation, fork, or operator compromise)")

// ErrNotEnoughPeers signals that fewer than the configured quorum K
// of peers returned a usable answer.
var ErrNotEnoughPeers = errors.New("not enough peers reached quorum")

// ErrInvalidPeerConfiguration reports a local configuration error, before any
// RPC requests are started. It is distinct from an unavailable peer quorum.
var ErrInvalidPeerConfiguration = errors.New("invalid multi-peer configuration")

// MultiClient fans queries out to N peers, recomputes each peer's
// claim locally, and returns the answer only if at least K of the
// peers agree byte-for-byte on the recomputed result. Disagreement
// (ANY peer that responded with a *different* internally-consistent
// answer) returns ErrPeerDisagreement, never a silent pick.
//
// Network errors and individual peer hash-mismatches are tolerated
// up to N-K of them; below that, ErrNotEnoughPeers.
//
// The fan-out is concurrent. Every peer is awaited, bounded by ctx and each
// client's HTTP timeout, before reconciling; no failure cancels the others.
// AskAllPeers and LimitRequests shorten the wait for peers beyond the quorum.
type MultiClient struct {
	Peers  []*Client
	Quorum int // K; 0 means unanimous, otherwise must be 1..len(Peers).

	patience time.Duration // see AskAllPeers; zero waits for every peer
}

// NewMultiClient builds a MultiClient with the given URLs. The default
// quorum is len(urls) — i.e., unanimous agreement. Lower the quorum
// only with eyes open: it weakens the security argument.
func NewMultiClient(urls []string) *MultiClient {
	peers := make([]*Client, len(urls))
	for i, u := range urls {
		peers[i] = NewClient(u)
	}
	return &MultiClient{Peers: peers, Quorum: len(urls)}
}

// AskAllPeers starts a run of several requests that should not wait long for a
// peer it can do without. When the others have reached the quorum, a request to
// all peers waits for the rest only until 30 seconds have passed since it began.
// A peer that is still silent then is not asked again until the next call.
func (m *MultiClient) AskAllPeers() {
	m.patience = usualRequestLimit
	for _, p := range m.Peers {
		p.silent.Store(false)
	}
}

// LimitRequests starts such a run for work that must end after total. One request
// may use all of it. A peer that the quorum can do without may use half of it, so
// that the others have time for the rest of the work.
func (m *MultiClient) LimitRequests(total time.Duration) {
	m.AskAllPeers()
	m.patience = min(total/2, usualRequestLimit)
	for _, p := range m.Peers {
		p.HTTP.Timeout = total
	}
}

// askPeers calls ask for every peer at the same time and returns when all calls
// have ended. It waits for all answers, because a late one can still disagree. See
// AskAllPeers for the only exception.
func (m *MultiClient) askPeers(ctx context.Context, q int, ask func(ctx context.Context, i int, p *Client) error) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	type answer struct {
		peer int
		err  error
	}
	answers := make(chan answer, len(m.Peers))
	for i, p := range m.Peers {
		go func() { answers <- answer{i, ask(ctx, i, p)} }()
	}
	canSpare := m.patience > 0 && q < len(m.Peers)
	var impatient <-chan time.Time
	if canSpare {
		timer := time.NewTimer(m.patience)
		defer timer.Stop()
		impatient = timer.C
	}
	usable, waitedEnough := 0, false
	ended := make([]bool, len(m.Peers))
	for left := len(m.Peers); left > 0; {
		select {
		case a := <-answers:
			left--
			ended[a.peer] = true
			if a.err == nil {
				usable++
			} else if canSpare && errors.Is(a.err, context.DeadlineExceeded) {
				m.Peers[a.peer].silent.Store(true)
			}
		case <-impatient:
			waitedEnough = true
		}
		if waitedEnough && usable >= q {
			for i, p := range m.Peers {
				if !ended[i] {
					p.silent.Store(true)
				}
			}
			stop()
		}
	}
}

// Validate checks the local peer configuration without making requests or
// changing the caller's quorum. Configured URLs that net/http requests
// identically are invalid repeats; see endpointKey. Different endpoints still
// do not establish independent services or operators.
func (m *MultiClient) Validate() error {
	_, err := m.requiredQuorum()
	return err
}

func (m *MultiClient) requiredQuorum() (int, error) {
	if m == nil || len(m.Peers) == 0 {
		return 0, fmt.Errorf("%w: no peers configured", ErrInvalidPeerConfiguration)
	}
	q := m.Quorum
	if q == 0 {
		q = len(m.Peers)
	}
	if q < 1 || q > len(m.Peers) {
		return 0, fmt.Errorf("%w: quorum must be zero (unanimous) or within the peer count", ErrInvalidPeerConfiguration)
	}
	seenURLs := make(map[string]int, len(m.Peers))
	for i, p := range m.Peers {
		if p == nil || p.HTTP == nil || strings.TrimSpace(p.URL) == "" {
			return 0, fmt.Errorf("%w: %s requires a client, HTTP client, and nonempty URL", ErrInvalidPeerConfiguration, PeerLabel(i))
		}
		key := endpointKey(strings.TrimSpace(p.URL))
		if earlier, duplicate := seenURLs[key]; duplicate {
			return 0, fmt.Errorf("%w: %s duplicates the configured URL of %s", ErrInvalidPeerConfiguration, PeerLabel(i), PeerLabel(earlier))
		}
		seenURLs[key] = i
	}
	return q, nil
}

// endpointKey folds URL spellings that net/http requests identically:
// scheme and host case, port number spelling, a default port, an empty path
// and a fragment. An IP address takes its canonical form, so zero-padded or
// uncompressed IPv6 and IPv4-mapped IPv6 match the plain address, and a host
// loses a single trailing root dot. Folding errs toward treating two spellings
// as one peer, which refuses the configuration. Paths, queries, user information, ports and IPv6 zones
// otherwise stay distinct. A value that does not parse as an absolute URL is
// compared exactly.
func endpointKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Opaque != "" || u.Hostname() == "" {
		return raw
	}
	scheme := strings.ToLower(u.Scheme)
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if len(host) > 1 && strings.HasSuffix(host, ".") && !strings.HasSuffix(host, "..") {
		// One trailing root dot names the same host; an empty label does not.
		host = strings.TrimSuffix(host, ".")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.Unmap().String()
	}
	if number, err := strconv.ParseUint(port, 10, 16); err == nil {
		port = strconv.FormatUint(number, 10)
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	authority := host
	if port != "" {
		authority = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	// url.URL escapes each part consistently, so a key parses back to itself.
	key := url.URL{Scheme: scheme, User: u.User, Host: authority, Path: u.Path, RawPath: u.RawPath,
		RawQuery: u.RawQuery, ForceQuery: u.ForceQuery}
	if key.Path == "" {
		key.Path, key.RawPath = "/", ""
	}
	return key.String()
}

// peerResult captures one peer's response to a fan-out query.
type peerResult struct {
	label   string
	headers []chain.Header
	err     error
}

// peerDetailedResult captures one peer's detailed response.
type peerDetailedResult struct {
	label    string
	detailed []DetailedHeader
	err      error
}

// FetchByHeightDetailed fans FetchByHeightDetailed to all peers and
// returns the slice only if at least Quorum peers agree on every
// header hash at every height. Cross-peer agreement on the (signed)
// momentum hash transitively implies agreement on the parsed
// content, since the content hash is bound into the signed envelope.
func (m *MultiClient) FetchByHeightDetailed(ctx context.Context, start, count uint64) ([]DetailedHeader, error) {
	q, err := m.requiredQuorum()
	if err != nil {
		return nil, err
	}
	if err := validateHeightRange(start, count); err != nil {
		return nil, err
	}

	results := make([]peerDetailedResult, len(m.Peers))
	m.askPeers(ctx, q, func(ctx context.Context, i int, p *Client) error {
		d, err := p.FetchByHeightDetailed(ctx, start, count)
		results[i] = peerDetailedResult{label: PeerLabel(i), detailed: d, err: err}
		return err
	})

	return reconcileDetailed(results, q)
}

// FetchByHeight fans the request to all peers and returns the slice
// only if at least Quorum peers returned identical (recomputed)
// header hashes for every height. If peers disagree, returns
// ErrPeerDisagreement with a per-peer summary embedded in the error.
func (m *MultiClient) FetchByHeight(ctx context.Context, start, count uint64) ([]chain.Header, error) {
	q, err := m.requiredQuorum()
	if err != nil {
		return nil, err
	}
	if err := validateHeightRange(start, count); err != nil {
		return nil, err
	}

	results := make([]peerResult, len(m.Peers))
	m.askPeers(ctx, q, func(ctx context.Context, i int, p *Client) error {
		h, err := p.FetchByHeight(ctx, start, count)
		results[i] = peerResult{label: PeerLabel(i), headers: h, err: err}
		return err
	})

	return reconcileByHeight(results, q)
}

// FetchFrontierAtAgreedHeight asks each peer for its frontier and
// picks the conservative agreed target = median(frontier_heights) -
// safetyMargin. Median (rather than min) prevents a single Byzantine
// peer reporting an ancient frontier from dragging the target
// arbitrarily backward — the F1 attack ("frontier drag") that caused
// the watch loop to silently report "caught up" forever (D1).
//
// After picking the target, it runs FetchByHeight(target, 1) which
// requires Quorum peers to agree on the (height, hash) at that height.
// Disagreement → ErrPeerDisagreement.
func (m *MultiClient) FetchFrontierAtAgreedHeight(ctx context.Context, safetyMargin uint64) (chain.Header, error) {
	q, err := m.requiredQuorum()
	if err != nil {
		return chain.Header{}, err
	}
	heights := make([]uint64, len(m.Peers))
	errs := make([]error, len(m.Peers))
	m.askPeers(ctx, q, func(ctx context.Context, i int, p *Client) error {
		h, err := p.FetchFrontier(ctx)
		heights[i], errs[i] = h.Height, err
		return err
	})

	usable := make([]uint64, 0, len(m.Peers))
	for i, h := range heights {
		if errs[i] != nil {
			continue
		}
		usable = append(usable, h)
	}
	if len(usable) < q {
		var failures []string
		for i, err := range errs {
			if err != nil {
				failures = append(failures, fmt.Sprintf("  %s: %v", PeerLabel(i), err))
			}
		}
		return chain.Header{}, fmt.Errorf("%w: %d/%d peers reached on frontier; quorum=%d; errors:\n%s",
			ErrNotEnoughPeers, len(usable), len(m.Peers), q, strings.Join(failures, "\n"))
	}
	// Median tolerates up to floor((n-1)/2) Byzantine peers without
	// dragging the target. Sort in place (caller owns `usable`).
	sortUint64(usable)
	medianHeight := usable[len(usable)/2]

	if medianHeight <= safetyMargin {
		return chain.Header{}, fmt.Errorf("median frontier height %d <= safetyMargin %d", medianHeight, safetyMargin)
	}
	target := medianHeight - safetyMargin

	headers, err := m.FetchByHeight(ctx, target, 1)
	if err != nil {
		return chain.Header{}, err
	}
	return headers[0], nil
}

// sortUint64 is a tiny in-place insertion sort; the slices we sort
// are bounded by len(Peers), typically ≤ 5, so insertion sort beats
// the runtime cost of importing sort.
func sortUint64(s []uint64) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
}

// samePrices compares the resource prices. The v1 hash does not cover them, and
// the verifier rejects a v1 header that carries one.
func samePrices(a, b chain.Header) bool {
	return a.NextFusionPrice == b.NextFusionPrice && a.NextWorkPrice == b.NextWorkPrice
}

// reconcileDetailed collects per-peer DetailedHeader slices, requires
// at least q peers returned a usable slice, and requires every
// (Height, HeaderHash, PublicKey, Signature, prices) tuple to be identical
// across those peers. Comparing the fields outside the hash (F3) prevents
// a peer from substituting an unhashed verifier-consumed field while
// agreeing on the hash. Returns the first usable peer's slice.
func reconcileDetailed(results []peerDetailedResult, q int) ([]DetailedHeader, error) {
	good := make([]peerDetailedResult, 0, len(results))
	var firstErrs []string
	for _, r := range results {
		if r.err != nil {
			firstErrs = append(firstErrs, fmt.Sprintf("  %s: %v", r.label, r.err))
			continue
		}
		good = append(good, r)
	}
	if len(good) < q {
		return nil, fmt.Errorf("%w: %d of %d peers usable, quorum %d; errors:\n%s",
			ErrNotEnoughPeers, len(good), len(results), q, strings.Join(firstErrs, "\n"))
	}
	pin := good[0]
	for _, r := range good[1:] {
		if len(r.detailed) != len(pin.detailed) {
			return nil, fmt.Errorf("%w: %s returned %d momentums, %s returned %d",
				ErrPeerDisagreement, r.label, len(r.detailed), pin.label, len(pin.detailed))
		}
		for i := range pin.detailed {
			if r.detailed[i].Header.Height != pin.detailed[i].Header.Height {
				return nil, fmt.Errorf("%w: %s height[%d]=%d vs %s height[%d]=%d",
					ErrPeerDisagreement, r.label, i, r.detailed[i].Header.Height,
					pin.label, i, pin.detailed[i].Header.Height)
			}
			if r.detailed[i].Header.HeaderHash != pin.detailed[i].Header.HeaderHash {
				return nil, fmt.Errorf("%w: at height %d, %s hash=%x vs %s hash=%x",
					ErrPeerDisagreement, pin.detailed[i].Header.Height,
					r.label, r.detailed[i].Header.HeaderHash,
					pin.label, pin.detailed[i].Header.HeaderHash)
			}
			if !bytes.Equal(r.detailed[i].Header.PublicKey, pin.detailed[i].Header.PublicKey) {
				return nil, fmt.Errorf("%w: at height %d, %s and %s disagree on public_key",
					ErrPeerDisagreement, pin.detailed[i].Header.Height, r.label, pin.label)
			}
			if !bytes.Equal(r.detailed[i].Header.Signature, pin.detailed[i].Header.Signature) {
				return nil, fmt.Errorf("%w: at height %d, %s and %s disagree on signature",
					ErrPeerDisagreement, pin.detailed[i].Header.Height, r.label, pin.label)
			}
			if !samePrices(r.detailed[i].Header, pin.detailed[i].Header) {
				return nil, fmt.Errorf("%w: at height %d, %s and %s disagree on resource prices",
					ErrPeerDisagreement, pin.detailed[i].Header.Height, r.label, pin.label)
			}
		}
	}
	return pin.detailed, nil
}

// FetchAccountBlocksByHeight fans the request to all peers and
// returns the slice only if at least Quorum peers agree on every
// block hash. Disagreement → ErrPeerDisagreement.
func (m *MultiClient) FetchAccountBlocksByHeight(ctx context.Context, addressBech32 string, start, count uint64) ([]chain.AccountBlock, error) {
	q, err := m.requiredQuorum()
	if err != nil {
		return nil, err
	}
	if _, err := validateAccountQuery(addressBech32, start, count); err != nil {
		return nil, err
	}

	type peerBlocksResult struct {
		label  string
		blocks []chain.AccountBlock
		err    error
	}
	results := make([]peerBlocksResult, len(m.Peers))
	m.askPeers(ctx, q, func(ctx context.Context, i int, p *Client) error {
		b, err := p.FetchAccountBlocksByHeight(ctx, addressBech32, start, count)
		results[i] = peerBlocksResult{label: PeerLabel(i), blocks: b, err: err}
		return err
	})

	good := make([]peerBlocksResult, 0, len(results))
	var firstErrs []string
	for _, r := range results {
		if r.err != nil {
			firstErrs = append(firstErrs, fmt.Sprintf("  %s: %v", r.label, r.err))
			continue
		}
		good = append(good, r)
	}
	if len(good) < q {
		return nil, fmt.Errorf("%w: %d of %d peers usable, quorum %d; errors:\n%s",
			ErrNotEnoughPeers, len(good), len(results), q, strings.Join(firstErrs, "\n"))
	}
	pin := good[0]
	for _, r := range good[1:] {
		if len(r.blocks) != len(pin.blocks) {
			return nil, fmt.Errorf("%w: %s returned %d blocks, %s returned %d",
				ErrPeerDisagreement, r.label, len(r.blocks), pin.label, len(pin.blocks))
		}
		for i := range pin.blocks {
			if r.blocks[i].BlockHash != pin.blocks[i].BlockHash {
				return nil, fmt.Errorf("%w: at height %d, %s hash=%x vs %s hash=%x",
					ErrPeerDisagreement, pin.blocks[i].Height,
					r.label, r.blocks[i].BlockHash,
					pin.label, pin.blocks[i].BlockHash)
			}
			// F3: account blocks carry pk/sig that ride along the
			// hash; substitution by a malicious peer is caught here.
			if !bytes.Equal(r.blocks[i].PublicKey, pin.blocks[i].PublicKey) {
				return nil, fmt.Errorf("%w: at block height %d, %s and %s disagree on public_key",
					ErrPeerDisagreement, pin.blocks[i].Height, r.label, pin.label)
			}
			if !bytes.Equal(r.blocks[i].Signature, pin.blocks[i].Signature) {
				return nil, fmt.Errorf("%w: at block height %d, %s and %s disagree on signature",
					ErrPeerDisagreement, pin.blocks[i].Height, r.label, pin.label)
			}
		}
	}
	return pin.blocks, nil
}

// reconcileByHeight collects per-peer slices, requires at least q
// peers returned a usable slice, and requires every (Height,
// HeaderHash, PublicKey, Signature, prices) tuple to be identical across
// those peers. Comparing the fields outside the hash (F3) prevents a peer
// from substituting an unhashed verifier-consumed field while still
// agreeing on the hash. Any disagreement is fatal.
func reconcileByHeight(results []peerResult, q int) ([]chain.Header, error) {
	good := make([]peerResult, 0, len(results))
	var firstErrs []string
	for _, r := range results {
		if r.err != nil {
			firstErrs = append(firstErrs, fmt.Sprintf("  %s: %v", r.label, r.err))
			continue
		}
		good = append(good, r)
	}
	if len(good) < q {
		return nil, fmt.Errorf("%w: %d of %d peers usable, quorum %d; errors:\n%s",
			ErrNotEnoughPeers, len(good), len(results), q, strings.Join(firstErrs, "\n"))
	}
	// Pin against the first usable peer's slice; require all others
	// agree on every compared field at every index.
	pin := good[0]
	for _, r := range good[1:] {
		if len(r.headers) != len(pin.headers) {
			return nil, fmt.Errorf("%w: %s returned %d headers, %s returned %d",
				ErrPeerDisagreement, r.label, len(r.headers), pin.label, len(pin.headers))
		}
		for i := range pin.headers {
			if r.headers[i].Height != pin.headers[i].Height {
				return nil, fmt.Errorf("%w: %s height[%d]=%d vs %s height[%d]=%d",
					ErrPeerDisagreement, r.label, i, r.headers[i].Height,
					pin.label, i, pin.headers[i].Height)
			}
			if r.headers[i].HeaderHash != pin.headers[i].HeaderHash {
				return nil, fmt.Errorf("%w: at height %d, %s hash=%x vs %s hash=%x",
					ErrPeerDisagreement, pin.headers[i].Height,
					r.label, r.headers[i].HeaderHash,
					pin.label, pin.headers[i].HeaderHash)
			}
			if !bytes.Equal(r.headers[i].PublicKey, pin.headers[i].PublicKey) {
				return nil, fmt.Errorf("%w: at height %d, %s and %s disagree on public_key",
					ErrPeerDisagreement, pin.headers[i].Height, r.label, pin.label)
			}
			if !bytes.Equal(r.headers[i].Signature, pin.headers[i].Signature) {
				return nil, fmt.Errorf("%w: at height %d, %s and %s disagree on signature",
					ErrPeerDisagreement, pin.headers[i].Height, r.label, pin.label)
			}
			if !samePrices(r.headers[i], pin.headers[i]) {
				return nil, fmt.Errorf("%w: at height %d, %s and %s disagree on resource prices",
					ErrPeerDisagreement, pin.headers[i].Height, r.label, pin.label)
			}
		}
	}
	return pin.headers, nil
}
