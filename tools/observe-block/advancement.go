package main

import "strconv"

type advanceConfiguration struct {
	enabled                 bool
	safetyMargin, batchSize string
}

// advanceProblem says why the watch tick was refused, or returns an empty string.
// State advancement is opt-in and limited to the already explicit RPC mode.
// No watch policy, endpoint, trust input, or retry is inferred from a report.
func advanceProblem(c configuration, seen map[string]bool, retention int) string {
	names := []string{"advance-state-once", "watch-safety-margin", "watch-batch-size", "collector"}
	missing := missingOptions(seen, names...)
	switch {
	case !seen[names[0]] && !seen[names[1]] && !seen[names[2]]:
		return ""
	case missing != "":
		return "for a watch tick, " + missing
	}
	margin, err := strconv.ParseUint(c.advance.safetyMargin, 10, 64)
	if err != nil || strconv.FormatUint(margin, 10) != c.advance.safetyMargin {
		return "--watch-safety-margin must be a number without leading zeros"
	}
	batch, err := strconv.ParseUint(c.advance.batchSize, 10, 64)
	if err != nil || strconv.FormatUint(batch, 10) != c.advance.batchSize || batch == 0 || batch > uint64(retention) {
		return "--watch-batch-size must be a number without leading zeros, from 1 to --retain-headers"
	}
	return ""
}

func advanceArguments(c configuration) []string {
	return []string{"watch", "--json", "--once", "--rpc", c.collection.rpc, "--quorum", "1",
		"--genesis-config", c.anchor, "--protocol-profile", c.profile, "--schedule", c.schedule,
		"--state", c.state, "--expect-context", c.pin, "--window", c.window, "--retain-headers", c.retention,
		"--safety-margin", c.advance.safetyMargin, "--batch-size", c.advance.batchSize}
}
