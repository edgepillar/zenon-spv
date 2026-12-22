package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/edgepillar/zenon-spv/internal/fetch"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

func TestScheduleDiagnosticsDoNotPrintEndpoints(t *testing.T) {
	const marker = "private-peer-marker"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, marker)
	}))
	defer server.Close()
	multi := fetch.NewMultiClient([]string{server.URL + "/" + marker + "?token=1", server.URL + "/" + marker + "?token=2"})
	var progress bytes.Buffer
	schedule, err := deriveSchedule(context.Background(), multi, 3, 2, 2, 1, &progress)
	if err == nil || schedule != nil {
		t.Fatal("failed local RPC returned a schedule")
	}
	text := progress.String() + err.Error()
	if strings.Contains(text, marker) || strings.Contains(text, server.URL) || !strings.Contains(text, "peer[1]") || !strings.Contains(text, "503") {
		t.Fatal("diagnostics disclosed endpoint data or lost useful status")
	}
}

func TestScheduleConflictingFrontierHidesEndpoints(t *testing.T) {
	headers, preimages := makeChain(t, 2)
	frontier := headers[1]
	frontier.TimestampUnix++
	signFixtureHeader(&frontier)
	wire := momentumJSON(frontier, preimages[1])
	a := startPeerWithFrontier(t, headers, preimages, nil, wire)
	b := startPeerWithFrontier(t, headers, preimages, nil, wire)
	defer a.Close()
	defer b.Close()
	multi := fetch.NewMultiClient([]string{a.URL + "/PRIVATE_PATH?token=PRIVATE_TOKEN", b.URL + "/PRIVATE_PATH"})
	var progress bytes.Buffer
	schedule, err := deriveSchedule(context.Background(), multi, 99, 1001, 1002, 1, &progress)
	if err == nil || schedule != nil || strings.Contains(err.Error()+progress.String(), "PRIVATE") || !strings.Contains(err.Error(), "peer[1]") {
		t.Fatal("frontier conflict disclosed its endpoint or lost the peer label")
	}
}

func TestScheduleFileOmitsEndpointCredentials(t *testing.T) {
	headers, preimages := makeChain(t, 3)
	a, b := startPeer(t, headers, preimages, nil), startPeer(t, headers[:2], preimages[:2], nil)
	defer a.Close()
	defer b.Close()
	private := func(url string) string {
		return strings.Replace(url, "http://", "http://PRIVATE_USER:PRIVATE_PASSWORD@", 1) + "/PRIVATE_PATH?key=PRIVATE_KEY"
	}
	path := filepath.Join(t.TempDir(), "schedule.json")
	// The last two endpoints differ only in the parts that are left out.
	if err := run([]string{"--peers", strings.Join([]string{private(a.URL), private(b.URL), b.URL + "/PRIVATE_OTHER"}, ","),
		"--chain-id", "99", "--from", "1001", "--through", "1002", "--out", path}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte("PRIVATE")) {
		t.Fatalf("schedule file kept endpoint credentials: %v", err)
	}
	s, err := verify.LoadProducerSchedule(path)
	if err != nil {
		t.Fatal(err)
	}
	peers := []string{a.URL, b.URL, b.URL + " (peer[3])"}
	heights := map[string]uint64{peers[0]: 1003, peers[1]: 1002, peers[2]: 1002}
	if !slices.Equal(s.SourcePeers, peers) || !maps.Equal(s.SourceHeights, heights) {
		t.Fatalf("source observations changed: %v %v", s.SourcePeers, s.SourceHeights)
	}
}

func TestScheduleHelpHidesEnvironmentPeers(t *testing.T) {
	t.Setenv("ZENON_SPV_PEERS", "https://PRIVATE_USER:PRIVATE_PASSWORD@private.invalid/PRIVATE_PATH?token=PRIVATE_TOKEN")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	old := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = old }()
	err = run([]string{"--help"})
	_ = w.Close()
	raw, readErr := io.ReadAll(r)
	if !errors.Is(err, flag.ErrHelp) || readErr != nil || bytes.Contains(raw, []byte("PRIVATE")) || !bytes.Contains(raw, []byte("-peers")) {
		t.Fatal("help disclosed environment endpoints or lost the peer option")
	}
}

func TestScheduleOptionErrors(t *testing.T) {
	t.Setenv("ZENON_SPV_PEERS", "")
	const peers = "http://127.0.0.1:1/a,http://127.0.0.1:1/b"
	output := filepath.Join(t.TempDir(), "schedule.json")
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no peer":        {[]string{"--from", "2", "--through", "3", "--out", output}, "at least two --peers"},
		"one peer":       {[]string{"--peers", "http://127.0.0.1:1", "--from", "2", "--through", "3", "--out", output}, "at least two --peers"},
		"no start":       {[]string{"--peers", peers, "--through", "3", "--out", output}, "--from and --through"},
		"no end":         {[]string{"--peers", peers, "--from", "2", "--out", output}, "--from and --through"},
		"reversed range": {[]string{"--peers", peers, "--from", "4", "--through", "3", "--out", output}, "--from=4 > --through=3"},
		"no output":      {[]string{"--peers", peers, "--from", "2", "--through", "3"}, "--out is required"},
	} {
		if err := run(tc.args); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error about %q", name, err, tc.want)
		}
		if _, err := os.Stat(output); !os.IsNotExist(err) {
			t.Errorf("%s: left an output file", name)
		}
	}
}
