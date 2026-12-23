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
// LimitWaits and LimitRequests bound the wait for peers that can no longer change
// whether there is a quorum.
type MultiClient struct {
	Peers  []*Client
	Quorum int // K; 0 means unanimous, otherwise must be 1..len(Peers).

	waits *waitLimits // see LimitWaits; nil waits for every peer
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

	return reconcileDetailed(askPeers(ctx, m, q, func(ctx context.Context, p *Client) ([]DetailedHeader, error) {
		return p.FetchByHeightDetailed(ctx, start, count)
	}), q)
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

	return reconcileByHeight(askPeers(ctx, m, q, func(ctx context.Context, p *Client) ([]chain.Header, error) {
		return p.FetchByHeight(ctx, start, count)
	}), q)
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
	frontiers, err := usableAnswers(askPeers(ctx, m, q, func(ctx context.Context, p *Client) (chain.Header, error) {
		return p.FetchFrontier(ctx)
	}), q)
	if err != nil {
		return chain.Header{}, err
	}
	usable := make([]uint64, len(frontiers))
	for i, frontier := range frontiers {
		usable[i] = frontier.value.Height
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
func reconcileDetailed(results []peerAnswer[[]DetailedHeader], q int) ([]DetailedHeader, error) {
	good, err := usableAnswers(results, q)
	if err != nil {
		return nil, err
	}
	pin := good[0]
	for _, r := range good[1:] {
		if len(r.value) != len(pin.value) {
			return nil, fmt.Errorf("%w: %s returned %d momentums, %s returned %d",
				ErrPeerDisagreement, r.label, len(r.value), pin.label, len(pin.value))
		}
		for i := range pin.value {
			if r.value[i].Header.Height != pin.value[i].Header.Height {
				return nil, fmt.Errorf("%w: %s height[%d]=%d vs %s height[%d]=%d",
					ErrPeerDisagreement, r.label, i, r.value[i].Header.Height,
					pin.label, i, pin.value[i].Header.Height)
			}
			if r.value[i].Header.HeaderHash != pin.value[i].Header.HeaderHash {
				return nil, fmt.Errorf("%w: at height %d, %s hash=%x vs %s hash=%x",
					ErrPeerDisagreement, pin.value[i].Header.Height,
					r.label, r.value[i].Header.HeaderHash,
					pin.label, pin.value[i].Header.HeaderHash)
			}
			if !bytes.Equal(r.value[i].Header.PublicKey, pin.value[i].Header.PublicKey) {
				return nil, fmt.Errorf("%w: at height %d, %s and %s disagree on public_key",
					ErrPeerDisagreement, pin.value[i].Header.Height, r.label, pin.label)
			}
			if !bytes.Equal(r.value[i].Header.Signature, pin.value[i].Header.Signature) {
				return nil, fmt.Errorf("%w: at height %d, %s and %s disagree on signature",
					ErrPeerDisagreement, pin.value[i].Header.Height, r.label, pin.label)
			}
			if !samePrices(r.value[i].Header, pin.value[i].Header) {
				return nil, fmt.Errorf("%w: at height %d, %s and %s disagree on resource prices",
					ErrPeerDisagreement, pin.value[i].Header.Height, r.label, pin.label)
			}
		}
	}
	return pin.value, nil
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

	good, err := usableAnswers(askPeers(ctx, m, q, func(ctx context.Context, p *Client) ([]chain.AccountBlock, error) {
		return p.FetchAccountBlocksByHeight(ctx, addressBech32, start, count)
	}), q)
	if err != nil {
		return nil, err
	}
	pin := good[0]
	for _, r := range good[1:] {
		if len(r.value) != len(pin.value) {
			return nil, fmt.Errorf("%w: %s returned %d blocks, %s returned %d",
				ErrPeerDisagreement, r.label, len(r.value), pin.label, len(pin.value))
		}
		for i := range pin.value {
			if r.value[i].BlockHash != pin.value[i].BlockHash {
				return nil, fmt.Errorf("%w: at height %d, %s hash=%x vs %s hash=%x",
					ErrPeerDisagreement, pin.value[i].Height,
					r.label, r.value[i].BlockHash,
					pin.label, pin.value[i].BlockHash)
			}
			// F3: account blocks carry pk/sig that ride along the
			// hash; substitution by a malicious peer is caught here.
			if !bytes.Equal(r.value[i].PublicKey, pin.value[i].PublicKey) {
				return nil, fmt.Errorf("%w: at block height %d, %s and %s disagree on public_key",
					ErrPeerDisagreement, pin.value[i].Height, r.label, pin.label)
			}
			if !bytes.Equal(r.value[i].Signature, pin.value[i].Signature) {
				return nil, fmt.Errorf("%w: at block height %d, %s and %s disagree on signature",
					ErrPeerDisagreement, pin.value[i].Height, r.label, pin.label)
			}
		}
	}
	return pin.value, nil
}

// reconcileByHeight collects per-peer slices, requires at least q
// peers returned a usable slice, and requires every (Height,
// HeaderHash, PublicKey, Signature, prices) tuple to be identical across
// those peers. Comparing the fields outside the hash (F3) prevents a peer
// from substituting an unhashed verifier-consumed field while still
// agreeing on the hash. Any disagreement is fatal.
func reconcileByHeight(results []peerAnswer[[]chain.Header], q int) ([]chain.Header, error) {
	good, err := usableAnswers(results, q)
	if err != nil {
		return nil, err
	}
	// Pin against the first usable peer's slice; require all others
	// agree on every compared field at every index.
	pin := good[0]
	for _, r := range good[1:] {
		if len(r.value) != len(pin.value) {
			return nil, fmt.Errorf("%w: %s returned %d headers, %s returned %d",
				ErrPeerDisagreement, r.label, len(r.value), pin.label, len(pin.value))
		}
		for i := range pin.value {
			if r.value[i].Height != pin.value[i].Height {
				return nil, fmt.Errorf("%w: %s height[%d]=%d vs %s height[%d]=%d",
					ErrPeerDisagreement, r.label, i, r.value[i].Height,
					pin.label, i, pin.value[i].Height)
			}
			if r.value[i].HeaderHash != pin.value[i].HeaderHash {
				return nil, fmt.Errorf("%w: at height %d, %s hash=%x vs %s hash=%x",
					ErrPeerDisagreement, pin.value[i].Height,
					r.label, r.value[i].HeaderHash,
					pin.label, pin.value[i].HeaderHash)
			}
			if !bytes.Equal(r.value[i].PublicKey, pin.value[i].PublicKey) {
				return nil, fmt.Errorf("%w: at height %d, %s and %s disagree on public_key",
					ErrPeerDisagreement, pin.value[i].Height, r.label, pin.label)
			}
			if !bytes.Equal(r.value[i].Signature, pin.value[i].Signature) {
				return nil, fmt.Errorf("%w: at height %d, %s and %s disagree on signature",
					ErrPeerDisagreement, pin.value[i].Height, r.label, pin.label)
			}
			if !samePrices(r.value[i], pin.value[i]) {
				return nil, fmt.Errorf("%w: at height %d, %s and %s disagree on resource prices",
					ErrPeerDisagreement, pin.value[i].Height, r.label, pin.label)
			}
		}
	}
	return pin.value, nil
}
