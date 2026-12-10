// SPDX-License-Identifier: MIT

package spv_test

import (
	"bufio"
	"bytes"
	"os"
	"strings"
	"testing"
)

// Distributed executables must carry the notice of every module they can
// link. A new or updated go.mod requirement needs a matching notice entry.
func TestThirdPartyNoticesCoverRequiredModules(t *testing.T) {
	mod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	notices, err := os.ReadFile("THIRD_PARTY_NOTICES")
	if err != nil {
		t.Fatal(err)
	}
	// Windows checkouts convert this file to CRLF line endings.
	entries := map[string]bool{}
	for _, line := range strings.Split(string(notices), "\n") {
		entries[strings.TrimSuffix(line, "\r")] = true
	}
	required := 0
	inBlock := false
	scanner := bufio.NewScanner(bytes.NewReader(mod))
	for scanner.Scan() {
		fields := strings.Fields(strings.SplitN(scanner.Text(), "//", 2)[0])
		switch {
		case len(fields) == 2 && fields[0] == "require" && fields[1] == "(":
			inBlock = true
			continue
		case inBlock && len(fields) == 1 && fields[0] == ")":
			inBlock = false
			continue
		case len(fields) == 3 && fields[0] == "require":
			fields = fields[1:]
		case !inBlock || len(fields) != 2:
			continue
		}
		required++
		if entry := fields[0] + "@" + fields[1] + "/LICENSE"; !entries[entry] {
			t.Errorf("THIRD_PARTY_NOTICES has no %q entry", entry)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if required == 0 || !entries["Go standard library and runtime"] {
		t.Fatalf("expected module requirements and the Go runtime notice, found %d requirements", required)
	}
}
