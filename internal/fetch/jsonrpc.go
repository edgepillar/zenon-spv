package fetch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// MaxResponseBytes caps one JSON-RPC response body, or the combined response
// bodies the client reads for a paginated height range. A malicious peer can
// otherwise force the
// process to allocate gigabytes via a large 200 OK body or — if
// transparent gzip is left on — a small compressed payload that
// expands wildly (D2: OOM via unbounded response). 64 MiB is well
// below typical RAM and several orders of magnitude above the largest
// legitimate response (a 100k-block momentum batch is far smaller).
const MaxResponseBytes = 64 * 1024 * 1024

// ErrResponseTooLarge marks a body or paginated range exceeding its byte budget.
var ErrResponseTooLarge = errors.New("rpc response exceeds size limit")

// A budget belongs to one call or complete range, never to the reusable Client.
type rpcResponseBudget struct {
	remaining int64
}

func newRPCResponseBudget() *rpcResponseBudget {
	return &rpcResponseBudget{remaining: MaxResponseBytes}
}

// Client is a minimal JSON-RPC 2.0 client for Zenon nodes. It supports
// only the subset of methods the SPV needs to build verifiable bundles.
//
// This package is read-only: it never sends transactions, never
// constructs requests that mutate node state, and never trusts the
// server's claimed `hash` field — every Momentum is recomputed locally
// before being returned upstream (see momentum.go).
// Calls do not follow HTTP redirects, even with a caller-supplied HTTP client.
// Select the final RPC URL explicitly; a peer must not replay queries elsewhere.
type Client struct {
	URL  string
	HTTP *http.Client

	silent atomic.Bool // see MultiClient.AskAllPeers
}

const (
	// usualRequestLimit is the time for one request unless a caller changes it.
	usualRequestLimit = 30 * time.Second
	// connectLimit is the time to open a connection, and again for its TLS
	// handshake. A host that is down gives no answer, however long one waits.
	connectLimit = 10 * time.Second
)

var errSilentPeer = errors.New("not asked again, because an earlier request got no answer in time")

// NewClient returns a Client with a sane default HTTP timeout and a
// transport that disables transparent gzip decompression. Disabling
// gzip is a defense against decompression-bomb peers (D2): a small
// gzipped payload could otherwise decompress while reading the response.
// HTTP_PROXY, HTTPS_PROXY and NO_PROXY apply as in other net/http clients.
//
// It speaks HTTP/1.1 only. There a query that times out closes its connection,
// and the next one opens another. With HTTP/2 all later queries would wait on a
// connection that has stopped answering, for example after a laptop slept.
func NewClient(url string) *Client {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &Client{
		URL: url,
		HTTP: &http.Client{
			Timeout: usualRequestLimit,
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				DialContext:         (&net.Dialer{Timeout: connectLimit}).DialContext,
				TLSHandshakeTimeout: connectLimit,
				DisableCompression:  true,
				Protocols:           protocols,
			},
		},
	}
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string {
	// Message is untrusted remote text and may echo request credentials.
	// Keep it available to explicit inspection, never ordinary logging.
	return fmt.Sprintf("rpc error %d", e.Code)
}

type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

// Call performs a JSON-RPC POST, validates its response envelope, and unmarshals
// result into out. HTTP redirects and envelope failures leave out untouched.
// Validation also applies when out is nil.
func (c *Client) Call(ctx context.Context, method string, params any, out any) error {
	return c.callWithBudget(ctx, method, params, out, newRPCResponseBudget())
}

func (c *Client) callWithBudget(ctx context.Context, method string, params any, out any, budget *rpcResponseBudget) error {
	result, err := c.callResultWithBudget(ctx, method, params, budget)
	if err != nil || out == nil {
		return err
	}
	if err := json.Unmarshal(result, out); err != nil {
		return callFailure("unmarshal result", err)
	}
	return nil
}

// callResultWithBudget gives internal decoders the result span of the validated,
// bounded response. A caller that retains a value copies the portion it owns.
func (c *Client) callResultWithBudget(ctx context.Context, method string, params any, budget *rpcResponseBudget) (json.RawMessage, error) {
	if c.silent.Load() {
		return nil, errSilentPeer
	}
	if budget.remaining <= 0 {
		return nil, ErrResponseTooLarge
	}
	request := rpcRequest{JSONRPC: "2.0", ID: 1, Method: method, Params: params}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, callFailure("marshal request", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return nil, callFailure("new request", err)
	}
	req.Header.Set("Content-Type", "application/json")
	// A peer can close a kept-alive connection just as the next query is sent.
	// Queries only read, so let net/http send one again on a new connection.
	// It does this for a POST that has this entry, and omits an empty entry
	// from the request.
	req.Header["Idempotency-Key"] = nil
	// Keep the selected endpoint fixed without mutating the supplied client.
	// Share its transport, timeout and cookie jar, but refuse every redirect.
	// ErrUseLastResponse lets the normal status check close the response body
	// and report only its status, without copying Location into diagnostics.
	httpClient := *c.HTTP
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, callFailure("post", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rpc http %d", resp.StatusCode)
	}
	// D2: cap the body at the remaining range budget. Read one extra byte
	// so we can distinguish "exactly at limit" from "exceeded limit".
	raw, err := readRPCBody(resp.Body, budget.remaining)
	if err != nil {
		return nil, callFailure("read body", err)
	}
	if int64(len(raw)) > budget.remaining {
		return nil, fmt.Errorf("%w: read %d bytes, remaining %d", ErrResponseTooLarge, len(raw), budget.remaining)
	}
	budget.remaining -= int64(len(raw))
	r, err := decodeRPCResponse(raw, request.ID)
	if err != nil {
		return nil, err
	}
	if r.Error != nil {
		return nil, r.Error
	}
	return r.Result, nil
}
