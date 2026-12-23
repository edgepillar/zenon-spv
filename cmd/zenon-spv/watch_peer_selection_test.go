package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestWatchPeerSelectionPrecedesConfiguration(t *testing.T) {
	t.Setenv("ZENON_SPV_PEERS", "http://PRIVATE_ENV_PEER_A.invalid,http://PRIVATE_ENV_PEER_B.invalid")
	t.Setenv("ZENON_SPV_RPC", "http://PRIVATE_ENV_RPC.invalid")
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"explicit RPC", []string{"--rpc", "http://selected.invalid", "--quorum", "2"}, 64, "--quorum must be"},
		{"empty explicit RPC", []string{"--rpc", ""}, 64, "--peers or --rpc required"},
		// Surrounding whitespace is trimmed as in fetch-bundle, so a blank
		// selection is missing rather than an invalid peer URL.
		{"blank explicit RPC", []string{"--rpc", "   "}, 64, "--peers or --rpc required"},
		{"padded explicit RPC", []string{"--rpc", "  http://selected.invalid  "}, 70, "genesis:"},
		{"explicit peers win", []string{"--rpc", "http://ignored.invalid", "--peers", "http://a.invalid,http://b.invalid", "--quorum", "2"}, 70, "genesis:"},
		{"explicit empty peers", []string{"--peers", "", "--quorum", "2"}, 64, "--quorum must be"},
		{"environment peers", []string{"--quorum", "2"}, 70, "genesis:"},
		// An unset variable in "$NODE1,$NODE2" must not leave one node to decide alone.
		{"empty peer", []string{"--peers", "http://a.invalid,"}, 64, "watch: invalid multi-peer configuration: peer[2] in a list of 2 is empty"},
		{"empty peer with --json", []string{"--json", "--peers", ",http://a.invalid"}, 64, "peer[1] in a list of 2 is empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			args := append([]string{"--state", filepath.Join(dir, "state.json"), "--genesis-config", filepath.Join(dir, "absent-anchor.json")}, tc.args...)
			code, out, diagnostics := captureSetupRun(t, func() int { return runWatch(args) })
			if code != tc.code || out != "" || !strings.Contains(diagnostics, tc.want) || strings.Contains(diagnostics, "PRIVATE_ENV") {
				t.Fatalf("watch selected the wrong peer configuration: exit=%d", code)
			}
		})
	}
}

func TestWatchRefusesAnEmptyPeerInTheEnvironment(t *testing.T) {
	t.Setenv("ZENON_SPV_PEERS", "http://PRIVATE_ENV_PEER_A.invalid,")
	t.Setenv("ZENON_SPV_RPC", "")
	missing := filepath.Join(t.TempDir(), "absent.json")
	base := []string{"--state", missing, "--genesis-config", missing}
	for want, args := range map[string][]string{
		"peer[2] in a list of 2 is empty": base,
		// Another selection does not read this list.
		"genesis:": append(base[:4:4], "--rpc", "http://selected.invalid"),
	} {
		code, out, diagnostics := captureSetupRun(t, func() int { return runWatch(args) })
		if code == 0 || out != "" || !strings.Contains(diagnostics, want) || strings.Contains(diagnostics, "PRIVATE_ENV") {
			t.Errorf("exit %d, %q, want %q", code, diagnostics, want)
		}
	}
}
