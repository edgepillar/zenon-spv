package conformance_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/fetch"
	"github.com/edgepillar/zenon-spv/internal/proof"
	"github.com/edgepillar/zenon-spv/internal/syncer"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

// TestOfflineWatchPeerFaults exercises the real RPC, quorum, verification,
// persistence, and trusted-resume paths against local peers. It is deliberately
// synthetic: agreed RPC responses are not evidence of consensus finality.
func TestOfflineWatchPeerFaults(t *testing.T) {
	for _, tc := range []struct {
		name       string
		peers      [3]string
		want       string
		detail     string
		advance    bool
		caughtUp   bool
		expire     bool
		maxHeaders int
	}{
		{name: "healthy", advance: true, want: "ACCEPT"},
		{name: "one-unavailable", peers: [3]string{"", "", "unavailable"}, advance: true, want: "ACCEPT"},
		{name: "one-wrong-rpc-id", peers: [3]string{"wrong-rpc-id", "", ""}, advance: true, want: "ACCEPT"},
		{name: "all-wrong-rpc-ids", peers: [3]string{"wrong-rpc-id", "wrong-rpc-id", "wrong-rpc-id"},
			want: "REFUSED ReasonMissingEvidence", detail: "not enough peers"},
		{name: "overwritten-rpc-error", peers: [3]string{"overwritten-rpc-error", "overwritten-rpc-error", "overwritten-rpc-error"},
			want: "REFUSED ReasonMissingEvidence", detail: "duplicate control field"},
		{name: "one-stale", peers: [3]string{"", "", "stale"}, advance: true, want: "ACCEPT"},
		{name: "one-replayed-target", peers: [3]string{"replayed-target", "", ""}, advance: true, want: "ACCEPT"},
		{name: "all-replayed-targets", peers: [3]string{"replayed-target", "replayed-target", "replayed-target"},
			want: "REFUSED ReasonMissingEvidence", detail: "expected height 2005"},
		{name: "all-replayed-batches", peers: [3]string{"replayed-batch", "replayed-batch", "replayed-batch"},
			want: "REFUSED ReasonMissingEvidence", detail: "expected height 2003"},
		{name: "quorum-loss", peers: [3]string{"", "unavailable", "unavailable"}, want: "REFUSED ReasonMissingEvidence", detail: "not enough peers"},
		{name: "valid-peer-fork", peers: [3]string{"", "", "fork"}, want: "REFUSED ReasonMissingEvidence", detail: "peers disagree"},
		{name: "invalid-signature", peers: [3]string{"signature", "signature", "signature"}, want: "REJECT ReasonInvalidSignature"},
		{name: "broken-anchor-link", peers: [3]string{"link", "link", "link"}, want: "REJECT ReasonBrokenLinkage"},
		{name: "unauthorized-producer", peers: [3]string{"producer", "producer", "producer"}, want: "REJECT ReasonUnauthorizedProducer"},
		{name: "missing-v2-price", peers: [3]string{"price", "price", "price"}, want: "REFUSED ReasonMissingEvidence"},
		{name: "expired-profile", expire: true, want: "REFUSED ReasonProtocolProfileCoverage"},
		{name: "oversized-header-batch", peers: [3]string{"oversized", "oversized", "oversized"},
			maxHeaders: 2, want: "REFUSED ReasonMissingEvidence", detail: "response does not match query"},
		{name: "one-replaced-range-list", peers: [3]string{"replaced-range-list", "", ""}, advance: true, want: "ACCEPT"},
		{name: "all-replaced-range-lists", peers: [3]string{"replaced-range-list", "replaced-range-list", "replaced-range-list"},
			want: "REFUSED ReasonMissingEvidence", detail: "invalid JSON-RPC response"},
		{name: "oversized-malformed-batch", peers: [3]string{"oversized-malformed", "oversized-malformed", "oversized-malformed"},
			maxHeaders: 2, want: "REFUSED ReasonMissingEvidence", detail: "response does not match query"},
		{name: "one-oversized-content", peers: [3]string{"oversized-content", "", ""}, advance: true, want: "ACCEPT"},
		{name: "all-oversized-content", peers: [3]string{"oversized-content", "oversized-content", "oversized-content"},
			want: "REFUSED ReasonMissingEvidence", detail: "response exceeds decoded entry limit"},
		{name: "all-oversized-frontier-content", peers: [3]string{"oversized-frontier-content", "oversized-frontier-content", "oversized-frontier-content"},
			want: "REFUSED ReasonMissingEvidence", detail: "peer[3]: getFrontierMomentum: rpc unmarshal result failed: response exceeds decoded entry limit"},
		{name: "one-private-frontier-error", peers: [3]string{"private-frontier-error", "", ""}, advance: true, want: "ACCEPT"},
		{name: "all-private-frontier-errors", peers: [3]string{"private-frontier-error", "private-frontier-error", "private-frontier-error"},
			want: "REFUSED ReasonMissingEvidence", detail: "peer[3]: rpc convert momentum failed"},
		{name: "all-replaced-content", peers: [3]string{"replaced-content", "replaced-content", "replaced-content"},
			want: "REFUSED ReasonMissingEvidence", detail: "invalid JSON-RPC response"},
		{name: "one-private-content-error", peers: [3]string{"private-content-error", "", ""}, advance: true, want: "ACCEPT"},
		{name: "all-private-content-errors", peers: [3]string{"private-content-error", "private-content-error", "private-content-error"},
			want: "REFUSED ReasonMissingEvidence", detail: "rpc convert momentum failed"},
		{name: "all-stale", peers: [3]string{"stale", "stale", "stale"}, caughtUp: true, want: "ACCEPT (caught up"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, headers, policy := transitionFixture(t)
			policy.W, policy.MaxHeaders = 1, tc.maxHeaders
			if tc.expire {
				policy.ProtocolProfile.ValidThrough = 2004
			}
			entries := make([]verify.ProducerEntry, len(headers))
			for i, h := range headers {
				entries[i] = verify.ProducerEntry{Height: h.Height, TimestampUnix: h.TimestampUnix,
					ProducingAddr: chain.PubKeyToAddress(h.PublicKey)}
			}
			schedule, err := verify.NewProducerSchedule(c.Transition.Anchor.ChainID,
				[]verify.ProducerCoverage{{FromHeight: 2001, ThroughHeight: 2006}}, entries, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			authorizer := verify.NewScheduleAuthorizer(schedule)
			opts := verify.VerifyOptions{Policy: policy, ProducerAuth: verify.ProducerAuthOptions{
				Mode: verify.ProducerAuthRequired, Authorizer: authorizer}}
			initial, err := verify.NewVerifiedState(c.Transition.Anchor, opts)
			if err != nil {
				t.Fatal(err)
			}
			result, initial := initial.Extend(headers[:2])
			if result.Outcome != verify.OutcomeAccept {
				t.Fatal(result)
			}
			path := filepath.Join(t.TempDir(), "state.json")
			if err := initial.Save(path); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			urls := make([]string, len(tc.peers))
			for i, mode := range tc.peers {
				urls[i] = startFaultPeer(t, c.Transition.Vectors, mode, i)
			}
			multi := fetch.NewMultiClient(urls)
			multi.Quorum = 2
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			out := &oneTickLog{cancel: cancel}
			saves := 0
			loop := syncer.Loop{Multi: multi, StatePath: path, Genesis: c.Transition.Anchor,
				Policy: policy, Authorizer: authorizer, SafetyMargin: 1, BatchSize: 3,
				Interval: time.Hour, Out: out,
				SaveState: func(path string, snapshot verify.HeaderState) error {
					saves++
					return verify.SaveHeaderState(path, snapshot)
				}}
			if err := loop.Run(ctx); err != nil || !out.ticked {
				t.Fatalf("watch did not complete a bounded tick: %v; %s", err, out.String())
			}
			log := out.String()
			if strings.Contains(strings.ToUpper(log), "PRIVATE_RPC") {
				t.Fatal("watch diagnostics disclosed a private remote value")
			}
			if !strings.Contains(log, "tick: "+tc.want) || !strings.Contains(log, tc.detail) {
				t.Fatalf("unexpected outcome, want %q / %q: %s", tc.want, tc.detail, log)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.advance && !bytes.Equal(before, after) {
				t.Fatal("non-progress tick replaced the trusted state with different bytes")
			}
			wantSaves := 0
			if tc.advance || tc.caughtUp {
				wantSaves = 1
			} else if strings.Contains(log, "tick: ACCEPT") {
				t.Fatal("failed evidence reported ACCEPT")
			}
			if saves != wantSaves {
				t.Fatalf("save calls=%d, want %d", saves, wantSaves)
			}
			resumed, err := verify.LoadTrustedState(path, c.Transition.Anchor, opts)
			if err != nil {
				t.Fatal(err)
			}
			wantTip := headers[1]
			if tc.advance {
				wantTip = headers[4]
				v := c.Transition.Vectors[3]
				r := resumed.VerifyCommitment(proof.CommitmentEvidence{Height: v.Header.Height,
					Target: v.Content[0], Flat: &proof.FlatContentEvidence{SortedHeaders: v.Content}})
				if r.Outcome != verify.OutcomeAccept || slices.Contains(r.Proven, verify.GuaranteeCanonicality) {
					t.Fatalf("resumed commitment violated its bounded guarantees: %s", r)
				}
				for _, tag := range []verify.TrustAssumption{verify.TrustConfiguredAnchor, verify.TrustPersistedState,
					verify.TrustExternalProtocolProfile, verify.TrustExternalProducerSchedule} {
					if !slices.Contains(r.TrustAssumptions, tag) {
						t.Errorf("resumed proof omitted %s", tag)
					}
				}
			}
			if tip, _ := resumed.Tip(); tip.HeaderHash != wantTip.HeaderHash {
				t.Fatalf("persisted tip differs from expected height %d", wantTip.Height)
			}
		})
	}
}

type oneTickLog struct {
	bytes.Buffer
	cancel context.CancelFunc
	ticked bool
}

func (w *oneTickLog) Write(p []byte) (int, error) {
	n, err := w.Buffer.Write(p)
	if strings.Contains(string(p), "tick: ") {
		w.ticked = true
		w.cancel()
	}
	return n, err
}

func startFaultPeer(t *testing.T, vectors []momentumVector, mode string, peer int) string {
	t.Helper()
	wire := faultPeerWire(t, vectors, mode, peer)
	if mode == "stale" {
		wire = wire[:2]
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode == "unavailable" {
			http.Error(w, "synthetic peer unavailable", http.StatusServiceUnavailable)
			return
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params []uint64        `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		var response any
		switch req.Method {
		case "ledger.getFrontierMomentum":
			response = wire[len(wire)-1]
			if mode == "oversized-frontier-content" {
				response = oversizedRPCMembers("content")
			}
			if mode == "private-frontier-error" {
				response = privateRPCConversionValue(t, wire[len(wire)-1], "content")
			}
		case "ledger.getMomentumsByHeight":
			if len(req.Params) != 2 || req.Params[0] < 2001 || req.Params[0]-2001 >= uint64(len(wire)) ||
				req.Params[1] == 0 || req.Params[1] > uint64(len(wire))-(req.Params[0]-2001) {
				http.Error(w, "requested height is unavailable", http.StatusNotFound)
				return
			}
			start := req.Params[0] - 2001
			if (mode == "replayed-target" && req.Params[0] == 2005) ||
				(mode == "replayed-batch" && req.Params[0] == 2003) {
				start = 0 // Valid fixture headers that do not answer this query.
			}
			end := start + req.Params[1]
			if mode == "oversized" && req.Params[0] == 2003 && end < uint64(len(wire)) {
				end++ // Ignore the requested count only for the incoming batch.
			}
			response = map[string]any{"list": wire[start:end]}
			if req.Params[0] == 2003 && mode == "private-content-error" {
				rows := slices.Clone(wire[start:end])
				rows[0] = privateRPCConversionValue(t, rows[0], "content")
				response = map[string]any{"list": rows}
			}
			if req.Params[0] == 2003 && (mode == "oversized-content" || mode == "replaced-content") {
				rows := slices.Clone(wire[start:end])
				if mode == "oversized-content" {
					rows[0] = oversizedRPCMembers("content")
				} else {
					rows[0] = json.RawMessage(fmt.Sprintf(`{"content":null,%s`, rows[0][1:]))
				}
				response = map[string]any{"list": rows}
			}
			if req.Params[0] == 2003 && (mode == "replaced-range-list" || mode == "oversized-malformed") {
				rows, err := json.Marshal(wire[start:end])
				if err != nil {
					t.Error(err)
					return
				}
				if mode == "replaced-range-list" {
					_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"list":[null],"LI\u017fT":%s}}`, rows)
				} else {
					_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"list":%s,"PRIVATE_UNREACHED_ROW"]}}`, rows[:len(rows)-1])
				}
				return
			}
		default:
			t.Errorf("unexpected method: %s", req.Method)
			http.Error(w, "unsupported method", http.StatusBadRequest)
			return
		}
		if mode == "wrong-rpc-id" {
			req.ID = json.RawMessage(`2`)
		}
		if mode == "overwritten-rpc-error" && req.Method == "ledger.getMomentumsByHeight" {
			raw, err := json.Marshal(response)
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"unavailable"},"error":null,"result":%s}`, raw)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": response}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func oversizedRPCMembers(field string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"%s":[%s"PRIVATE_UNREACHED_MEMBER"]}`, field,
		strings.Repeat("null,", fetch.MaxEvidenceListMembers)))
}

func privateRPCConversionValue(t *testing.T, raw json.RawMessage, field string) json.RawMessage {
	t.Helper()
	var row map[string]any
	if err := json.Unmarshal(raw, &row); err != nil {
		t.Fatal(err)
	}
	const privateValue = "PRIVATE_RPC_CONVERSION1QQQQQQ"
	if field == "content" {
		row[field] = []any{map[string]any{"address": privateValue, "height": 1, "hash": strings.Repeat("0", 64)}}
	} else {
		row[field] = privateValue
	}
	encoded, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func faultPeerWire(t *testing.T, vectors []momentumVector, mode string, peer int) []json.RawMessage {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 99 // Deterministic signing material for synthetic momentum fixtures.
	key := ed25519.NewKeyFromSeed(seed)
	wire := make([]json.RawMessage, len(vectors))
	var previous chain.Hash
	for i, v := range vectors {
		h := v.Header
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(v.Momentum, &fields); err != nil {
			t.Fatal(err)
		}
		if i >= 2 {
			switch mode {
			case "signature":
				if i == 2 {
					h.Signature = slices.Clone(h.Signature)
					h.Signature[0] ^= 1
				}
			case "fork", "link", "producer":
				if mode != "producer" {
					h.PreviousHash = previous
					if mode == "link" && i == 2 {
						h.PreviousHash = chain.Hash{0xff}
					}
					if mode == "fork" {
						h.TimestampUnix += uint64(peer+1) * 10
					}
					h.HeaderHash = h.ComputeHash()
				}
				h.PublicKey = key.Public().(ed25519.PublicKey)
				h.Signature = ed25519.Sign(key, h.HeaderHash[:])
			}
		}
		for name, value := range map[string]any{"hash": h.HeaderHash, "previousHash": h.PreviousHash,
			"timestamp": h.TimestampUnix, "publicKey": h.PublicKey, "signature": h.Signature} {
			encoded, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			fields[name] = encoded
		}
		if mode == "price" && i >= 2 {
			delete(fields, "nextFusionPrice")
		}
		encoded, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		wire[i], previous = encoded, h.HeaderHash
	}
	return wire
}
