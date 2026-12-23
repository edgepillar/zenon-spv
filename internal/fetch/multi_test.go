package fetch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edgepillar/zenon-spv/internal/chain"
)

// twoServers returns two test servers, one canonical, one which can be
// programmed to disagree. Cleanup via t.Cleanup.
func twoServers(t *testing.T, mutator func(m map[string]any)) (string, string) {
	t.Helper()
	canonical := emptyContentMomentum(99)
	alternate := emptyContentMomentum(99)
	if mutator != nil {
		mutator(alternate)
		// Re-derive the alternate's claimed hash to keep it
		// internally consistent. The recomputation in
		// convertAndVerify will pass; only cross-peer comparison
		// will catch the divergence.
		alternate["hash"] = recomputeAlternateHash(alternate)
	}
	mk := func(m map[string]any) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Method string `json:"method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			body := map[string]any{"jsonrpc": "2.0", "id": 1}
			switch req.Method {
			case "ledger.getMomentumsByHeight":
				body["result"] = map[string]any{"list": []any{m}}
			case "ledger.getFrontierMomentum":
				body["result"] = m
			default:
				t.Fatalf("unexpected method %q", req.Method)
			}
			_ = json.NewEncoder(w).Encode(body)
		}))
	}
	a := mk(canonical)
	b := mk(alternate)
	t.Cleanup(func() { a.Close(); b.Close() })
	return a.URL, b.URL
}

func recomputeAlternateHash(m map[string]any) string {
	// Reuse the convertAndVerify path: marshal then unmarshal back as
	// rpcMomentum, recompute, return hex.
	raw, _ := json.Marshal(m)
	var rm rpcMomentum
	_ = json.Unmarshal(raw, &rm)
	// Drop the (now-stale) claimed hash so convertAndVerify won't
	// reject our internal call. We only need the recomputed hash.
	rm.Hash = "0000000000000000000000000000000000000000000000000000000000000000"
	// Force consistency by computing inline.
	dataHash := sha3sum(nil)
	contentHash, _ := contentHashOf(rm.Content)
	prev, _ := decodeHex32(rm.PreviousHash)
	changes, _ := decodeHex32(rm.ChangesHash)
	var hb = struct {
		Version, ChainIdentifier, Height, TimestampUnix  uint64
		PreviousHash, DataHash, ContentHash, ChangesHash [32]byte
	}{rm.Version, rm.ChainIdentifier, rm.Height, rm.Timestamp, prev, dataHash, contentHash, changes}
	_ = hb
	// Easier: use chain.Header.ComputeHash
	h := buildBareHeader(rm, dataHash, contentHash, prev, changes)
	out := h.ComputeHash()
	const hexd = "0123456789abcdef"
	buf := make([]byte, 64)
	for i, b := range out {
		buf[2*i] = hexd[b>>4]
		buf[2*i+1] = hexd[b&0xf]
	}
	return string(buf)
}

func TestMultiClient_AllAgree(t *testing.T) {
	a, b := twoServers(t, nil)
	mc := NewMultiClient([]string{a, b})
	got, err := mc.FetchByHeight(context.Background(), 99, 1)
	if err != nil {
		t.Fatalf("expected agreement, got %v", err)
	}
	if got[0].Height != 99 {
		t.Errorf("height: %d", got[0].Height)
	}
}

func TestMultiClient_Disagreement(t *testing.T) {
	// Mutate timestamp on the alternate; recompute will give a
	// different hash; cross-peer check should REFUSE.
	a, b := twoServers(t, func(m map[string]any) {
		m["timestamp"] = uint64(1700001234) // different from canonical
	})
	mc := NewMultiClient([]string{a, b})
	_, err := mc.FetchByHeight(context.Background(), 99, 1)
	if !errors.Is(err, ErrPeerDisagreement) {
		t.Fatalf("expected ErrPeerDisagreement, got %v", err)
	}
}

// TestAttack_MultiRefusesSignatureDisagreement demonstrates F3: a
// malicious peer can return the agreed-upon HeaderHash but mutate
// the unhashed PublicKey or Signature fields. Reconciliation now
// includes those fields in the agreement key and refuses.
func TestAttack_MultiRefusesSignatureDisagreement(t *testing.T) {
	// Both peers serve the same momentum, but peer B mutates the
	// signature byte (still base64-valid; HeaderHash unchanged since
	// signatures are not in the hash envelope).
	a, b := twoServers(t, func(m map[string]any) {
		m["signature"] = "AQ==" // 0x01 single-byte; differs from "" canonical
	})
	mc := NewMultiClient([]string{a, b})
	_, err := mc.FetchByHeight(context.Background(), 99, 1)
	if !errors.Is(err, ErrPeerDisagreement) {
		t.Fatalf("F3: signature mutation not caught; want ErrPeerDisagreement, got %v", err)
	}
}

// A v1 hash does not cover the resource prices, and the verifier rejects v1
// headers that carry one. A peer that adds a price must show up as a
// disagreement in any position, not as a rejection of the agreed headers.
func TestMultiClient_V1PriceIsPeerDisagreement(t *testing.T) {
	for _, field := range []string{"nextFusionPrice", "nextWorkPrice"} {
		for position := range 3 {
			t.Run(fmt.Sprintf("%s/%d", field, position), func(t *testing.T) {
				healthy, priced := twoServers(t, func(m map[string]any) { m[field] = uint64(1000) })
				urls := []string{healthy + "/a", healthy + "/b", healthy + "/c"}
				urls[position] = priced
				mc := NewMultiClient(urls)
				mc.Quorum = 2
				if headers, err := mc.FetchByHeight(context.Background(), 99, 1); headers != nil || !errors.Is(err, ErrPeerDisagreement) {
					t.Fatalf("headers: %+v %v", headers, err)
				}
				if detailed, err := mc.FetchByHeightDetailed(context.Background(), 99, 1); detailed != nil || !errors.Is(err, ErrPeerDisagreement) {
					t.Fatalf("detailed headers: %+v %v", detailed, err)
				}
			})
		}
	}
}

// TestAttack_FrontierDragByMaliciousPeer demonstrates D1: a single
// peer reporting an ancient frontier height must not drag the agreed
// target backward. The fix uses median rather than min over
// responding peers, so one Byzantine peer in three is outvoted.
//
// Pre-fix behavior (min-of-all): target = min(10, 1000, 1000) - 6 = 4.
// The verifier silently reports "caught up" forever even though real
// frontier ≥ 1000.
//
// Post-fix behavior (median): target = median(10, 1000, 1000) - 6 = 994.
// Subsequent fetch at 994 succeeds; the verifier advances correctly.
func TestAttack_FrontierDragByMaliciousPeer(t *testing.T) {
	// Mock peer that:
	//   - returns its configured `frontier` on getFrontierMomentum;
	//   - returns the *requested* height on getMomentumsByHeight
	//     (so agreed-target queries succeed when peers honestly serve).
	mk := func(frontier uint64) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Method string `json:"method"`
				Params []any  `json:"params"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			body := map[string]any{"jsonrpc": "2.0", "id": 1}
			switch req.Method {
			case "ledger.getFrontierMomentum":
				body["result"] = emptyContentMomentum(frontier)
			case "ledger.getMomentumsByHeight":
				// params: [start, count]
				start := uint64(0)
				if len(req.Params) > 0 {
					if f, ok := req.Params[0].(float64); ok {
						start = uint64(f)
					}
				}
				body["result"] = map[string]any{"list": []any{emptyContentMomentum(start)}}
			default:
				t.Fatalf("unexpected method %q", req.Method)
			}
			_ = json.NewEncoder(w).Encode(body)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	low, middle, high := mk(10), mk(990), mk(1000)
	// Median(10, 990, 1000) = 990; safetyMargin 6 → target 984, wherever the
	// malicious peer is in the list.
	for _, peers := range [][]string{
		{low, middle, high}, {low, high, middle}, {middle, low, high},
		{middle, high, low}, {high, low, middle}, {high, middle, low},
	} {
		header, err := NewMultiClient(peers).FetchFrontierAtAgreedHeight(context.Background(), 6)
		if err != nil {
			t.Fatalf("D1: median should outvote single malicious peer; got %v", err)
		}
		if header.Height != 984 {
			t.Fatalf("D1: agreed frontier height %d != 984 — min-of-all may have dragged it backward", header.Height)
		}
	}
	// A target must stay above zero.
	if header, err := NewMultiClient([]string{low}).FetchFrontierAtAgreedHeight(context.Background(), 9); err != nil || header.Height != 1 {
		t.Fatalf("margin below the frontier: height %d, %v", header.Height, err)
	}
	if header, err := NewMultiClient([]string{low}).FetchFrontierAtAgreedHeight(context.Background(), 10); err == nil {
		t.Fatalf("margin equal to the frontier selected height %d", header.Height)
	}
}

func TestMultiClient_NotEnoughPeers(t *testing.T) {
	// Both peers serve a known-bad bundle; only one is dropped (404),
	// quorum=2 means we should fail with ErrNotEnoughPeers.
	good := emptyContentMomentum(99)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": 1,
			"result": map[string]any{"list": []any{good}},
		})
	}))
	defer srv.Close()
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer dead.Close()

	mc := NewMultiClient([]string{srv.URL, dead.URL}) // Quorum=2 by default
	_, err := mc.FetchByHeight(context.Background(), 99, 1)
	if !errors.Is(err, ErrNotEnoughPeers) {
		t.Fatalf("expected ErrNotEnoughPeers, got %v", err)
	}
}

// Each compared field must count on its own. The hash does not cover the key,
// the signature or v1 prices, and a peer can pair any of them with any hash.
func TestReconciliationComparesEveryField(t *testing.T) {
	base := chain.Header{Height: 7, HeaderHash: chain.Hash{1}, PublicKey: []byte{2}, Signature: []byte{3}}
	for name, edit := range map[string]func(*chain.Header){
		"nothing": func(*chain.Header) {}, "height": func(h *chain.Header) { h.Height++ },
		"hash": func(h *chain.Header) { h.HeaderHash[0]++ }, "key": func(h *chain.Header) { h.PublicKey = []byte{9} },
		"signature":    func(h *chain.Header) { h.Signature = []byte{9} },
		"fusion price": func(h *chain.Header) { h.NextFusionPrice++ }, "work price": func(h *chain.Header) { h.NextWorkPrice++ },
	} {
		other := base
		edit(&other)
		headers, err := reconcileByHeight([]peerResult{{headers: []chain.Header{base}}, {headers: []chain.Header{other}}}, 2)
		if (err == nil) != (name == "nothing") || (err != nil && (headers != nil || !errors.Is(err, ErrPeerDisagreement))) {
			t.Errorf("headers with another %s: %v", name, err)
		}
		detailed, err := reconcileDetailed([]peerDetailedResult{
			{detailed: []DetailedHeader{{Header: base}}}, {detailed: []DetailedHeader{{Header: other}}}}, 2)
		if (err == nil) != (name == "nothing") || (err != nil && (detailed != nil || !errors.Is(err, ErrPeerDisagreement))) {
			t.Errorf("detailed headers with another %s: %v", name, err)
		}
	}
	short := []chain.Header{base}
	if _, err := reconcileByHeight([]peerResult{{headers: append(short, base)}, {headers: short}}, 2); !errors.Is(err, ErrPeerDisagreement) {
		t.Errorf("missing header: %v", err)
	}
	if _, err := reconcileDetailed([]peerDetailedResult{{detailed: make([]DetailedHeader, 2)}, {detailed: make([]DetailedHeader, 1)}}, 2); !errors.Is(err, ErrPeerDisagreement) {
		t.Errorf("missing detailed header: %v", err)
	}
}

func TestAccountBlockQuorumComparesHashKeyAndSignature(t *testing.T) {
	serve := func(b rpcAccountBlock) string {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"list": []any{b}}})
		}))
		t.Cleanup(server.Close)
		return server.URL
	}
	base := queryAccountBlock(t, 10, zeroQueryAddress)
	changed, err := convertAndVerifyAccountBlock(base)
	if err != nil {
		t.Fatal(err)
	}
	changed.Difficulty++
	for name, edit := range map[string]func(*rpcAccountBlock){
		"nothing": func(*rpcAccountBlock) {},
		// The hash fits the content, so only the comparison between peers can notice it.
		"content":   func(b *rpcAccountBlock) { b.Difficulty, b.Hash = changed.Difficulty, hashHex(changed.ComputeHash()) },
		"key":       func(b *rpcAccountBlock) { b.PublicKey = "AQ==" },
		"signature": func(b *rpcAccountBlock) { b.Signature = "AQ==" },
	} {
		other := base
		edit(&other)
		blocks, err := NewMultiClient([]string{serve(base), serve(other)}).FetchAccountBlocksByHeight(context.Background(), zeroQueryAddress, 10, 1)
		if (err == nil) != (name == "nothing") || (err != nil && (blocks != nil || !errors.Is(err, ErrPeerDisagreement))) {
			t.Errorf("block with another %s: %v", name, err)
		}
	}
}

// A quorum must also tolerate a peer that never answers, not only one that fails.
func TestSilentPeerLeavesTimeForTheQuorum(t *testing.T) {
	var asked atomic.Int64
	done := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		asked.Add(1)
		<-done
	}))
	defer silent.Close()
	defer close(done)
	healthy, _ := twoServers(t, nil)
	for quorum, requests := range map[int]int64{1: 1, 2: 3} {
		asked.Store(0)
		mc := NewMultiClient([]string{healthy, silent.URL})
		mc.Quorum = quorum
		mc.LimitRequests(400 * time.Millisecond)
		if quorum == 1 {
			// Only the end of the patience can end this wait early.
			mc.LimitRequests(20 * time.Second)
			mc.patience = 100 * time.Millisecond
		}
		start := time.Now()
		for range 3 {
			headers, err := mc.FetchByHeight(context.Background(), 99, 1)
			if quorum == 1 && (err != nil || len(headers) != 1) || quorum == 2 && !errors.Is(err, ErrNotEnoughPeers) {
				t.Errorf("quorum %d: %d headers, %v", quorum, len(headers), err)
			}
		}
		if got := asked.Load(); got != requests || time.Since(start) > 15*time.Second {
			t.Errorf("quorum %d: silent peer got %d requests in %s, want %d", quorum, got, time.Since(start), requests)
		}
		if mc.AskAllPeers(); mc.Peers[1].silent.Load() {
			t.Errorf("quorum %d: a new run still leaves the silent peer out", quorum)
		}
	}
}

// The limits for a connection and its TLS handshake end before those of a request.
// Such a peer must not cost its time again in the same run.
func TestPeerWithoutConnectionIsAskedOnce(t *testing.T) {
	healthy, _ := twoServers(t, nil)
	_, down := (&net.Dialer{Timeout: time.Nanosecond}).Dial("tcp", "127.0.0.1:1")
	for name, failure := range map[string]error{"connection": down, "handshake": os.ErrDeadlineExceeded} {
		var asked atomic.Int64
		mc := NewMultiClient([]string{healthy, "http://down.invalid"})
		mc.Quorum = 1
		mc.LimitRequests(time.Minute)
		mc.Peers[1].HTTP.Transport = diagnosticTransport(func(*http.Request) (*http.Response, error) {
			asked.Add(1)
			return nil, failure
		})
		for range 3 {
			if headers, err := mc.FetchByHeight(context.Background(), 99, 1); err != nil || len(headers) != 1 {
				t.Errorf("%s: %d headers, %v", name, len(headers), err)
			}
		}
		if got := asked.Load(); got != 1 {
			t.Errorf("%s: asked %d times", name, got)
		}
	}
	transport := NewClient(healthy).HTTP.Transport.(*http.Transport)
	if transport.DialContext == nil || transport.TLSHandshakeTimeout != connectLimit {
		t.Error("a connection has no limit of its own")
	}
}

// delayed passes each request on to the server at target and holds its answer back.
func delayed(t *testing.T, target string, delay time.Duration) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response, err := http.Post(target, "application/json", r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = response.Body.Close() }()
		time.Sleep(delay)
		_, _ = io.Copy(w, response.Body)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// While the quorum is not reached, a slow peer must keep all of its time.
func TestSlowPeersAreNotGivenUpBeforeTheQuorum(t *testing.T) {
	healthy, _ := twoServers(t, nil)
	mc := NewMultiClient([]string{delayed(t, healthy, 200*time.Millisecond), delayed(t, healthy, 200*time.Millisecond)})
	mc.Quorum = 1
	mc.LimitRequests(time.Minute)
	mc.patience = 10 * time.Millisecond
	if headers, err := mc.FetchByHeight(context.Background(), 99, 1); err != nil || len(headers) != 1 {
		t.Fatalf("%d headers, %v", len(headers), err)
	}
}

// Reaching the quorum must not end the wait at once. A later peer can disagree.
func TestLateAnswerCanStillDisagree(t *testing.T) {
	healthy, other := twoServers(t, func(m map[string]any) { m["timestamp"] = uint64(1700001234) })
	mc := NewMultiClient([]string{healthy, delayed(t, other, 200*time.Millisecond)})
	mc.Quorum = 1
	mc.LimitRequests(time.Minute)
	if headers, err := mc.FetchByHeight(context.Background(), 99, 1); headers != nil || !errors.Is(err, ErrPeerDisagreement) {
		t.Fatalf("%d headers, %v", len(headers), err)
	}
}

func TestLimitRequestsDividesTheTime(t *testing.T) {
	for total, patience := range map[time.Duration]time.Duration{
		30 * time.Second: 15 * time.Second, 5 * time.Minute: 30 * time.Second, 10 * time.Second: 5 * time.Second,
	} {
		mc := NewMultiClient([]string{"http://a.invalid", "http://b.invalid"})
		if mc.LimitRequests(total); mc.patience != patience || mc.Peers[0].HTTP.Timeout != total || mc.Peers[1].HTTP.Timeout != total {
			t.Errorf("total %s: patience %s, request %s", total, mc.patience, mc.Peers[0].HTTP.Timeout)
		}
	}
}
