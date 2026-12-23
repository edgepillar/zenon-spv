// SPDX-License-Identifier: MIT

package fetch

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestParsePeers(t *testing.T) {
	for list, want := range map[string][]string{
		"":                                nil,
		"  ":                              nil,
		"http://a.invalid":                {"http://a.invalid"},
		" http://a.invalid , http://b/x ": {"http://a.invalid", "http://b/x"},
	} {
		if got, err := ParsePeers(list); err != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %q %v", list, got, err)
		}
	}
	for list, want := range map[string]string{
		"http://PRIVATE.invalid,":             "peer[2] in a list of 2 is empty",
		",http://PRIVATE.invalid":             "peer[1] in a list of 2 is empty",
		"http://PRIVATE.invalid, ,http://b.c": "peer[2] in a list of 3 is empty",
		",":                                   "peer[1] in a list of 2 is empty",
	} {
		got, err := ParsePeers(list)
		if !errors.Is(err, ErrInvalidPeerConfiguration) || got != nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "PRIVATE") {
			t.Errorf("%q: %q %v", list, got, err)
		}
	}
}
