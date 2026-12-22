package fetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A server can close a kept-alive connection just as the next query is sent.
// Queries only read, so one is sent again on a new connection. A connection
// that never answered is not reused, so a silent server cannot cause a loop.
func TestCallSurvivesClosedReusedConnection(t *testing.T) {
	for _, tc := range []struct {
		name           string
		closed         int64
		requests, fail int
	}{
		{"reused connection", 2, 3, -1},
		{"new connection", 1, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, sent := r.Header["Idempotency-Key"]; sent {
					t.Error("the marker for net/http reached the peer")
				}
				if body, err := io.ReadAll(r.Body); err != nil || string(body) != `{"jsonrpc":"2.0","id":1,"method":"test.method","params":[7]}` {
					t.Errorf("request body %q: %v", body, err)
				}
				if requests.Add(1) == tc.closed {
					conn, _, err := http.NewResponseController(w).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					_ = conn.Close()
					return
				}
				_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":"ok"}`)
			}))
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			client := NewClient(server.URL)
			for call := range 2 {
				var result string
				err := client.Call(ctx, "test.method", []any{7}, &result)
				if call == tc.fail {
					if err == nil {
						t.Fatal("a closed new connection returned a result")
					}
					break
				}
				if err != nil || result != "ok" {
					t.Fatalf("call %d: result %q: %v", call+1, result, err)
				}
			}
			if got := requests.Load(); got != int64(tc.requests) {
				t.Fatalf("peer received %d requests, want %d", got, tc.requests)
			}
		})
	}
}

// A connection can stop answering without closing, for example after a laptop
// slept. A later query must not wait on it, even if the peer offers HTTP/2.
func TestClientLeavesConnectionThatStopsAnswering(t *testing.T) {
	type connection struct{}
	var connections, onFirst atomic.Int64
	done := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Value(connection{}) == int64(1) && onFirst.Add(1) > 1 {
			<-done
			return
		}
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":%q}`, r.Proto)
	}))
	server.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
		return context.WithValue(ctx, connection{}, connections.Add(1))
	}
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	defer close(done)

	client := NewClient(server.URL)
	transport := client.HTTP.Transport.(*http.Transport)
	transport.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	transport.TLSClientConfig.NextProtos = nil
	// A custom TLS configuration alone would turn HTTP/2 off.
	transport.ForceAttemptHTTP2 = true
	for call, limit := range []time.Duration{20 * time.Second, 200 * time.Millisecond, 20 * time.Second} {
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		var protocol string
		err := client.Call(ctx, "test.method", []any{}, &protocol)
		cancel()
		if call == 1 {
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("query on the silent connection: %v", err)
			}
		} else if err != nil || protocol != "HTTP/1.1" {
			t.Fatalf("call %d: protocol %q: %v", call+1, protocol, err)
		}
	}
}
