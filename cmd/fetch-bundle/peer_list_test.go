// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The bundle would otherwise lack evidence that the caller asked for, and the verifier
// would accept the rest.
func TestEmptyTargetsAreRefused(t *testing.T) {
	const address = "z1qxemdeddedxpyllarxxxxxxxxxxxxxxxsy3fmg"
	for _, tc := range []struct{ option, list, want string }{
		{"--commitments", address + ",", "--commitments: entry 2 of 2 is empty"},
		{"--commitments", " ," + address, "--commitments: entry 1 of 2 is empty"},
		{"--segments", address + ":5,," + address + ":7", "--segments: entry 2 of 3 is empty"},
	} {
		out := filepath.Join(t.TempDir(), "bundle.json")
		err := run([]string{"--rpc", "http://127.0.0.1:1", "--height", "10", "--count", "6", "--out", out, tc.option, tc.list})
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s %q: %v", tc.option, tc.list, err)
		}
	}
}

// An unset variable in "$NODE1,$NODE2" must not leave one node to decide alone.
func TestEmptyPeerIsRefusedBeforeRPCAndOutput(t *testing.T) {
	out := filepath.Join(t.TempDir(), "bundle.json")
	const want = "peer[2] in a list of 2 is empty"
	t.Setenv("ZENON_SPV_RPC", "")
	t.Setenv("ZENON_SPV_PEERS", "")
	if err := run([]string{"--peers", "http://PRIVATE.invalid,", "--height", "10", "--count", "6", "--out", out}); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "PRIVATE") {
		t.Errorf("option: %v", err)
	}
	t.Setenv("ZENON_SPV_PEERS", "http://PRIVATE.invalid,")
	if err := run([]string{"--height", "10", "--count", "6", "--out", out}); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("environment: %v", err)
	}
	// Another selection does not read the list in the environment.
	for _, args := range [][]string{{"--rpc", "http://127.0.0.1:1"}, {"--peers", "http://127.0.0.1:1"}} {
		if err := run(append(args, "--height", "10", "--count", "6", "--out", out)); err == nil || strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v", args, err)
		}
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("a bundle was written: %v", err)
	}
}
