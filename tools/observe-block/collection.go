package main

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/edgepillar/zenon-spv/internal/fetch"
)

type collectionConfiguration struct {
	binary, hash, rpc, height, count, commitments, segments, momentumHeights string
}

// collectionProblem says why the proof source was refused, or returns an empty string.
// A local file and a single explicitly selected RPC are mutually exclusive.
// No frontier, checkpoint, implicit endpoint, quorum or renewal is selected.
func collectionProblem(c configuration, seen map[string]bool, retention int) string {
	names := []string{"collector", "collector-sha256", "rpc", "height", "count", "commitments", "segments", "momentum-heights"}
	if seen["bundle"] {
		for _, name := range names {
			if seen[name] {
				return "--bundle excludes --" + name
			}
		}
		return ""
	}
	if missing := missingOptions(seen, names[:5]...); missing != "" {
		return "without --bundle, " + missing
	}
	endpoint, err := url.Parse(c.collection.rpc)
	if err != nil || len(c.collection.rpc) > 4096 || endpoint.Hostname() == "" ||
		(endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.Fragment != "" {
		return "--rpc must be an http or https URL with a host and without a fragment"
	}
	if !digest(c.collection.hash) {
		return "--collector-sha256 " + notDigest
	}
	// The collector reads a leading zero as octal and would then fetch another
	// range than the one checked here. Accept only plain decimal spellings.
	height, err := strconv.ParseInt(c.collection.height, 10, 64)
	if err != nil || height <= 0 || strconv.FormatInt(height, 10) != c.collection.height {
		return "--height must be a positive number without leading zeros"
	}
	count, err := strconv.Atoi(c.collection.count)
	if err != nil || count < 1 || count > retention || height <= int64(count) || strconv.Itoa(count) != c.collection.count {
		return "--count must be a number without leading zeros, from 1 to --retain-headers and below --height"
	}
	if seen["momentum-heights"] {
		if _, err := fetch.ParseMomentumHeights(c.collection.momentumHeights, uint64(height)-uint64(count), uint64(height)); err != nil {
			return "--momentum-heights must be increasing heights inside the range of --height and --count"
		}
	}
	target, other, value := "commitments", "segments", c.collection.commitments
	if c.command == "verify-segment" {
		target, other, value = other, target, c.collection.segments
	}
	if !seen[target] || seen[other] || !validTargetArgument(value) {
		return "--command " + c.command + " needs --" + target + " and excludes --" + other
	}
	return ""
}

func validTargetArgument(value string) bool {
	return strings.TrimSpace(value) != "" && len(value) <= 32<<10
}

func collectionArguments(c configuration) []string {
	args := []string{"--rpc", c.collection.rpc, "--height", c.collection.height, "--count", c.collection.count,
		"--proof-only", "--out", "-", "--timeout", c.timeout.String()}
	if c.collection.momentumHeights != "" {
		args = append(args, "--momentum-heights", c.collection.momentumHeights)
	}
	if c.command == "verify-segment" {
		return append(args, "--segments", c.collection.segments)
	}
	return append(args, "--commitments", c.collection.commitments)
}
