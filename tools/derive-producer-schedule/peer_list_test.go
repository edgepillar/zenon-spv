// SPDX-License-Identifier: MIT

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// Two of three nodes would be sufficient here, but not what the caller asked for.
func TestEmptyPeerIsRefused(t *testing.T) {
	err := run([]string{"--peers", "http://PRIVATE.invalid,,http://b.invalid", "--from", "5", "--through", "6", "--out", filepath.Join(t.TempDir(), "list.json")})
	if err == nil || !strings.Contains(err.Error(), "peer[2] in a list of 3 is empty") || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatal(err)
	}
}
