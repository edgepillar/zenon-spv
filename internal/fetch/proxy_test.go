package fetch

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// net/http reads the proxy variables once per process, so the request runs in a
// child. The reserved .invalid name cannot resolve: only a proxy can answer it.
func TestClientUsesConfiguredProxy(t *testing.T) {
	const helper = "SPV_FETCH_PROXY_HELPER"
	if os.Getenv(helper) != "" {
		var result string
		if err := NewClient("http://peer.invalid/").Call(context.Background(), "test.method", nil, &result); err != nil || result != "proxied" {
			t.Fatalf("result %q: %v", result, err)
		}
		return
	}
	var target string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target = r.URL.String()
		_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":"proxied"}`)
	}))
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestClientUsesConfiguredProxy$")
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if upper := strings.ToUpper(name); upper != "HTTP_PROXY" && upper != "NO_PROXY" && upper != "REQUEST_METHOD" {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, helper+"=1", "HTTP_PROXY="+proxy.URL)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if target != "http://peer.invalid/" {
		t.Fatalf("proxy received %q", target)
	}
}
