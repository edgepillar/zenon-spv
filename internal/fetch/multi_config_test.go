package fetch

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/edgepillar/zenon-spv/internal/chain"
)

func TestMultiFrontierZeroQuorumAllPeersUnavailable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	multi := NewMultiClient([]string{server.URL})
	multi.Quorum = 0
	header, err := multi.FetchFrontierAtAgreedHeight(context.Background(), 0)
	if header.HeaderHash != (chain.Hash{}) || !errors.Is(err, ErrNotEnoughPeers) {
		t.Fatalf("unavailable frontier returned evidence: height=%d err=%v", header.Height, err)
	}
}

func TestRepeatedPeerURLCannotSupplyQuorum(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1,
			"result": map[string]any{"list": []any{emptyContentMomentum(99)}}})
	}))
	defer server.Close()
	for _, quorum := range []int{0, 1, 2} {
		multi := NewMultiClient([]string{server.URL, server.URL})
		multi.Quorum = quorum
		got, err := multi.FetchByHeight(context.Background(), 99, 1)
		if !errors.Is(err, ErrInvalidPeerConfiguration) || len(got) != 0 || requests.Load() != 0 {
			t.Fatalf("one endpoint supplied repeated peer votes: quorum=%d rows=%d requests=%d err=%v", quorum, len(got), requests.Load(), err)
		}
		if multi.Quorum != quorum || len(multi.Peers) != 2 {
			t.Fatal("duplicate detection silently rewrote the requested quorum or peer list")
		}
	}
}

func TestEquivalentPeerURLSpellingsCannotSupplyQuorum(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1,
			"result": map[string]any{"list": []any{emptyContentMomentum(99)}}})
	}))
	defer server.Close()
	alias := "HTTP://" + strings.ToUpper(strings.TrimPrefix(server.URL, "http://")) + "/#peer"
	multi := NewMultiClient([]string{server.URL, alias})
	multi.Quorum = 1
	if got, err := multi.FetchByHeight(context.Background(), 99, 1); !errors.Is(err, ErrInvalidPeerConfiguration) || len(got) != 0 || requests.Load() != 0 {
		t.Fatalf("a respelled endpoint supplied a second vote: rows=%d requests=%d err=%v", len(got), requests.Load(), err)
	}
	for _, pair := range [][2]string{
		{"https://node.example", "https://Node.Example:443/"},
		{"http://node.example:80/", "HTTP://NODE.EXAMPLE"},
		{"https://[2001:DB8::1]:443", "https://[2001:db8::1]/"},
		{"https://node.example/rpc#a", "https://node.example/rpc#b"},
		{"https://[2001:0db8:0000:0000:0000:0000:0000:0001]", "https://[2001:db8::1]"},
		{"http://[::ffff:127.0.0.1]:8545/", "http://127.0.0.1:8545"},
		{"https://[::FFFF:7F00:1]:8545", "https://127.0.0.1:8545"},
		{"https://node.example./", "https://node.example"},
		{"https://NODE.EXAMPLE.:443", "https://node.example/"},
		{"http://node.example:080", "http://node.example"},
		{"https://node.example:08443", "https://node.example:8443"},
	} {
		if err := NewMultiClient(pair[:]).Validate(); !errors.Is(err, ErrInvalidPeerConfiguration) {
			t.Errorf("%q and %q: got %v, want ErrInvalidPeerConfiguration", pair[0], pair[1], err)
		}
	}
	for _, pair := range [][2]string{
		{"https://node.example", "http://node.example"},
		{"https://node.example", "https://node.example:8443"},
		{"http://node.example", "http://node.example:443"},
		{"https://node.example", "https://node.example:80"},
		{"https://node.example/a", "https://node.example/b"},
		{"https://node.example/rpc", "https://node.example/rpc/"},
		{"https://node.example/?a=1", "https://node.example/?a=2"},
		{"https://one@node.example", "https://two@node.example"},
		{"not a url", "Not A Url"},
		{"https://[fe80::1%25en0]", "https://[fe80::1%25en1]"},
		{"https://[2001:db8::1]", "https://[2001:db8::2]"},
		{"https://127.0.0.1", "https://[::1]"},
		{"https://node.example", "https://node.example.com"},
		{"https://node.example..", "https://node.example"},
	} {
		if err := NewMultiClient(pair[:]).Validate(); err != nil {
			t.Errorf("%q and %q are distinct endpoints: %v", pair[0], pair[1], err)
		}
	}
}

// These adapters assert that failure never returns partial evidence.
func failedMultiQueries() map[string]func(*testing.T, *MultiClient) error {
	return map[string]func(*testing.T, *MultiClient) error{
		"headers": func(t *testing.T, m *MultiClient) error {
			h, err := m.FetchByHeight(context.Background(), 99, 1)
			if len(h) != 0 {
				t.Fatal("failed query returned headers")
			}
			return err
		},
		"detailed": func(t *testing.T, m *MultiClient) error {
			h, err := m.FetchByHeightDetailed(context.Background(), 99, 1)
			if len(h) != 0 {
				t.Fatal("failed query returned detailed headers")
			}
			return err
		},
		"frontier": func(t *testing.T, m *MultiClient) error {
			h, err := m.FetchFrontierAtAgreedHeight(context.Background(), 0)
			if h.Height != 0 || !h.HeaderHash.IsZero() {
				t.Fatal("failed query returned a frontier")
			}
			return err
		},
		"account blocks": func(t *testing.T, m *MultiClient) error {
			blocks, err := m.FetchAccountBlocksByHeight(context.Background(), zeroQueryAddress, 1, 1)
			if len(blocks) != 0 {
				t.Fatal("failed query returned account blocks")
			}
			return err
		},
	}
}

func TestMultiInvalidConfigurationMakesNoRequests(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	peer := NewClient(server.URL)
	for name, multi := range map[string]*MultiClient{
		"nil client":          nil,
		"empty peers":         {},
		"negative quorum":     {Peers: []*Client{peer}, Quorum: -1},
		"excessive quorum":    {Peers: []*Client{peer}, Quorum: 2},
		"nil peer":            {Peers: []*Client{peer, nil}, Quorum: 1},
		"missing HTTP client": {Peers: []*Client{peer, {URL: server.URL + "/private-peer-value"}}, Quorum: 1},
		"empty URL":           {Peers: []*Client{peer, NewClient(" \t")}, Quorum: 1},
		"same client twice":   {Peers: []*Client{peer, peer}, Quorum: 2},
		"same URL twice":      NewMultiClient([]string{server.URL + "/private-peer-value", server.URL + "/private-peer-value"}),
		"whitespace alias":    NewMultiClient([]string{server.URL, " \t" + server.URL + "\n"}),
	} {
		t.Run(name, func(t *testing.T) {
			if err := multi.Validate(); !errors.Is(err, ErrInvalidPeerConfiguration) {
				t.Fatalf("invalid configuration validated: %v", err)
			}
			for name, query := range failedMultiQueries() {
				t.Run(name, func(t *testing.T) {
					err := query(t, multi)
					if !errors.Is(err, ErrInvalidPeerConfiguration) {
						t.Fatalf("want configuration error, got %v", err)
					}
					if strings.Contains(err.Error(), "private-peer-value") || strings.Contains(err.Error(), server.URL) {
						t.Fatal("configuration error echoed a peer URL")
					}
					if requests.Load() != 0 {
						t.Fatal("invalid configuration triggered RPC activity")
					}
				})
			}
		})
	}
}

func TestDistinctURLValuesDoNotClaimOperatorIndependence(t *testing.T) {
	// Do not collapse routes, credentials, or query values into a hostname.
	// Such endpoints may still share a server/operator; validation cannot tell.
	urls := []string{
		"https://peer.invalid/rpc", "https://peer.invalid/other-rpc",
		"https://peer.invalid/rpc?network=another", "https://user:private-peer-value@peer.invalid/rpc",
	}
	multi := NewMultiClient(urls)
	multi.Quorum = 0
	if err := multi.Validate(); err != nil || multi.Quorum != 0 || len(multi.Peers) != len(urls) {
		t.Fatalf("distinct routes were silently collapsed or changed: %v", err)
	}
	for i, peer := range multi.Peers {
		if peer.URL != urls[i] {
			t.Fatal("validation rewrote an outgoing endpoint")
		}
	}
}

func TestMultiZeroQuorumAllQueriesRefuseUnavailablePeers(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	multi := NewMultiClient([]string{server.URL})
	multi.Quorum = 0
	for name, query := range failedMultiQueries() {
		t.Run(name, func(t *testing.T) {
			if err := query(t, multi); !errors.Is(err, ErrNotEnoughPeers) {
				t.Fatalf("unavailable unanimous quorum: %v", err)
			}
			if multi.Quorum != 0 {
				t.Fatal("query changed the caller's quorum setting")
			}
		})
	}
}

func TestMultiFrontierQuorumAppliesBeforeTargetQuery(t *testing.T) {
	var targetRequests atomic.Int64
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid test request", http.StatusBadRequest)
			return
		}
		var result any = emptyContentMomentum(99)
		if req.Method == "ledger.getMomentumsByHeight" {
			targetRequests.Add(1)
			result = map[string]any{"list": []any{emptyContentMomentum(99)}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
	}))
	defer good.Close()
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer dead.Close()
	for _, q := range []int{0, 2, 1} {
		targetRequests.Store(0)
		multi := NewMultiClient([]string{good.URL, dead.URL})
		multi.Quorum = q
		header, err := multi.FetchFrontierAtAgreedHeight(context.Background(), 0)
		if q == 1 {
			if err != nil || header.Height != 99 || targetRequests.Load() != 1 {
				t.Fatalf("explicit one-peer quorum did not complete target agreement: %v", err)
			}
		} else if !errors.Is(err, ErrNotEnoughPeers) || header.Height != 0 || targetRequests.Load() != 0 {
			t.Fatalf("quorum %d started target lookup without enough frontiers: %v", q, err)
		}
		if multi.Quorum != q {
			t.Fatal("frontier query changed the caller's quorum")
		}
	}
}

func TestMultiZeroQuorumAgreementAndDisagreement(t *testing.T) {
	a, b := twoServers(t, nil)
	multi := NewMultiClient([]string{a, b})
	multi.Quorum = 0
	if err := multi.Validate(); err != nil || multi.Quorum != 0 {
		t.Fatalf("explicit unanimous setting is invalid or was mutated: %v", err)
	}
	if h, err := multi.FetchByHeight(context.Background(), 99, 1); err != nil || len(h) != 1 {
		t.Fatalf("unanimous header agreement: %v", err)
	}
	if h, err := multi.FetchByHeightDetailed(context.Background(), 99, 1); err != nil || len(h) != 1 {
		t.Fatalf("unanimous detailed agreement: %v", err)
	}
	if h, err := multi.FetchFrontierAtAgreedHeight(context.Background(), 0); err != nil || h.Height != 99 {
		t.Fatalf("unanimous frontier agreement: %v", err)
	}
	a, b = twoServers(t, func(m map[string]any) { m["timestamp"] = uint64(1700001234) })
	for _, q := range []int{0, 1} {
		multi := NewMultiClient([]string{a, b})
		multi.Quorum = q
		if h, err := multi.FetchFrontierAtAgreedHeight(context.Background(), 0); !errors.Is(err, ErrPeerDisagreement) || h.Height != 0 {
			t.Fatalf("quorum %d masked disagreement: %v", q, err)
		}
	}
}

// The key of a key is itself, so two spellings never fold to different keys
// depending on how often they were normalized.
func FuzzEndpointKeyIsStable(f *testing.F) {
	for _, seed := range []string{"https://node.example", "http://[::ffff:127.0.0.1]:8545/",
		"https://user@Node.Example.:443/a?b#c", "https://[fe80::1%25en0]/", "not a url", "A0000://000000000..",
		"http://d::ffff:127.0.0.1.:00000", "A://%25800",
		"//://0"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if key := endpointKey(raw); endpointKey(key) != key {
			t.Fatalf("endpointKey(%q) = %q is not stable", raw, key)
		}
	})
}
