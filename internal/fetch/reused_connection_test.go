package fetch

import (
	"context"
	"fmt"
	"io"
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
