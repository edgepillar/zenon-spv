// SPDX-License-Identifier: MIT

package fetch

import (
	"fmt"
	"strings"
)

// ParsePeers returns the URLs of a comma-separated list, or nil for an empty list. An
// empty entry is an error. It usually comes from an unset variable, as in "$NODE1,$NODE2",
// and without the error fewer nodes than intended would have to agree.
func ParsePeers(list string) ([]string, error) {
	if strings.TrimSpace(list) == "" {
		return nil, nil
	}
	urls := strings.Split(list, ",")
	for i := range urls {
		urls[i] = strings.TrimSpace(urls[i])
		if urls[i] == "" {
			return nil, fmt.Errorf("%w: %s in a list of %d is empty; check for a missing URL or an extra comma", ErrInvalidPeerConfiguration, PeerLabel(i), len(urls))
		}
	}
	return urls, nil
}
