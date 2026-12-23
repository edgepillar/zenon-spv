// Command observe-block performs one bounded block check. Its default modes
// are read-only; explicitly selected advancement first attempts one watch tick.
// It supervises reviewed verifier and consumer binaries and can first collect
// proof-only evidence from an explicitly selected RPC through a pinned collector.
// It neither chooses trust inputs nor turns diagnostic matching into finality.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/edgepillar/zenon-spv/internal/verify"
)

const (
	maxReportBytes       = 4 << 20
	maxExpectationsBytes = 256 << 10
	maxBinaryBytes       = 128 << 20
	maxSummaryBytes      = 1024
)

type configuration struct {
	verifier, consumer, verifierHash, consumerHash                              string
	command, anchor, profile, schedule, state, bundle, expectations, privateDir string
	pin, window, retention                                                      string
	timeout                                                                     time.Duration
	collection                                                                  collectionConfiguration
	advance                                                                     advanceConfiguration
	problem                                                                     string // why the options were refused, without their values
}

type incompleteOutputObservation struct {
	StdoutEOF        bool `json:"stdout_eof"`
	StderrEOF        bool `json:"stderr_eof"`
	WaitDelayExpired bool `json:"wait_delay_expired"`
}

type observation struct {
	ExitCode         *int64                       `json:"exit_code"`
	ElapsedNS        int64                        `json:"elapsed_ns"`
	StdoutBytes      int64                        `json:"stdout_bytes"`
	StderrBytes      int64                        `json:"stderr_bytes"`
	IncompleteOutput *incompleteOutputObservation `json:"incomplete_output,omitempty"`
}

type summary struct {
	Version        uint32       `json:"schema_version"`
	Status         string       `json:"status"`
	Category       *string      `json:"category"`
	CheckedTargets int          `json:"checked_targets"`
	ElapsedNS      int64        `json:"elapsed_ns"`
	Verifier       observation  `json:"verifier"`
	Consumer       observation  `json:"consumer"`
	Collector      *observation `json:"collector,omitempty"`
	Watch          *observation `json:"watch,omitempty"`
}

type consumption struct {
	Version        uint32  `json:"schema_version"`
	Status         string  `json:"status"`
	Category       *string `json:"category"`
	CheckedTargets int     `json:"checked_targets"`
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, diagnostics io.Writer) int {
	c, ok := parseConfiguration(args)
	if !ok {
		_, _ = fmt.Fprintln(diagnostics, "observe-block: "+c.problem)
		return 64
	}
	r, code := observe(ctx, c)
	raw, err := json.Marshal(r)
	if err == nil {
		raw = append(raw, '\n')
		var n int
		n, err = stdout.Write(raw)
		if err == nil && n != len(raw) {
			err = io.ErrShortWrite
		}
	}
	if err != nil {
		_, _ = fmt.Fprintln(diagnostics, "observe-block: cannot write result")
		return 70
	}
	return code
}

func parseConfiguration(args []string) (configuration, bool) {
	c := configuration{timeout: 30 * time.Second}
	fs := flag.NewFlagSet("observe-block", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	seen := make(map[string]bool)
	refuse := func(problem string) (configuration, bool) {
		c.problem = problem
		return c, false
	}
	c.problem = "unknown option, or an option without a value"
	add := func(name string, destination *string) {
		fs.Func(name, "explicit local pilot input", func(value string) error {
			if seen[name] || value == "" {
				c.problem = "--" + name + " is repeated or empty"
				return errors.New("duplicate or empty option")
			}
			seen[name], *destination = true, value
			return nil
		})
	}
	for _, option := range []struct {
		name  string
		value *string
	}{
		{"verifier", &c.verifier}, {"consumer", &c.consumer}, {"verifier-sha256", &c.verifierHash}, {"consumer-sha256", &c.consumerHash},
		{"command", &c.command}, {"genesis-config", &c.anchor}, {"protocol-profile", &c.profile}, {"schedule", &c.schedule},
		{"state", &c.state}, {"bundle", &c.bundle}, {"expectations", &c.expectations}, {"private-dir", &c.privateDir},
		{"expect-context", &c.pin}, {"window", &c.window}, {"retain-headers", &c.retention},
		{"collector", &c.collection.binary}, {"collector-sha256", &c.collection.hash}, {"rpc", &c.collection.rpc},
		{"height", &c.collection.height}, {"count", &c.collection.count}, {"commitments", &c.collection.commitments}, {"segments", &c.collection.segments},
		{"momentum-heights", &c.collection.momentumHeights},
		{"watch-safety-margin", &c.advance.safetyMargin}, {"watch-batch-size", &c.advance.batchSize},
	} {
		add(option.name, option.value)
	}
	fs.BoolFunc("advance-state-once", "explicitly attempt one state-writing watch tick before RPC observation", func(value string) error {
		if seen["advance-state-once"] || value != "true" {
			c.problem = "--advance-state-once is repeated or has a value"
			return errors.New("duplicate or disabled advancement selection")
		}
		seen["advance-state-once"], c.advance.enabled = true, true
		return nil
	})
	const timeoutRange = "--timeout must be given once, positive and at most one minute, for example 30s"
	fs.Func("timeout", "per-child deadline, positive and at most one minute", func(value string) error {
		var err error
		c.timeout, err = time.ParseDuration(value)
		if err != nil || seen["timeout"] {
			c.problem = timeoutRange
			return errors.New("duplicate or invalid duration")
		}
		seen["timeout"] = true
		return nil
	})
	// Require every input separately; an optional timeout cannot stand in for a
	// missing path. Policy validation shares the verifier's depth/capacity rule.
	required := []string{"verifier", "consumer", "verifier-sha256", "consumer-sha256", "command", "genesis-config", "protocol-profile", "schedule", "state", "expectations", "private-dir", "expect-context", "window", "retain-headers"}
	// The flag package's own errors repeat supplied names and values.
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return refuse(missingOptions(nil, required...) + "; see docs/block-observer.md")
	} else if err != nil {
		return c, false
	}
	if fs.NArg() != 0 {
		return refuse("an argument belongs to no option")
	}
	if missing := missingOptions(seen, required...); missing != "" {
		return refuse(missing)
	}
	k, err := strconv.Atoi(c.retention)
	p := verify.PolicyForTier(c.window)
	p.RetainHeaders = k
	switch {
	case c.timeout <= 0 || c.timeout > time.Minute:
		return refuse(timeoutRange)
	case !slices.Contains([]string{"verify-commitment", "verify-segment"}, c.command):
		return refuse("--command must be verify-commitment or verify-segment")
	case !slices.Contains([]string{"low", "medium", "high"}, c.window):
		return refuse("--window must be low, medium or high")
	case !digest(c.pin):
		return refuse("--expect-context " + notDigest)
	case !digest(c.verifierHash):
		return refuse("--verifier-sha256 " + notDigest)
	case !digest(c.consumerHash):
		return refuse("--consumer-sha256 " + notDigest)
	case err != nil || k <= 0 || p.ValidateRetention() != nil:
		return refuse("--retain-headers must be a number above the depth of --window and at most 4096")
	}
	c.problem = collectionProblem(c, seen, k)
	if c.problem == "" {
		c.problem = advanceProblem(c, seen, k)
	}
	return c, c.problem == ""
}

const notDigest = "must have 64 lowercase hexadecimal digits"

// missingOptions names the options that were not given, or returns an empty string.
func missingOptions(seen map[string]bool, names ...string) string {
	var missing []string
	for _, name := range names {
		if !seen[name] {
			missing = append(missing, "--"+name)
		}
	}
	if missing == nil {
		return ""
	}
	return "missing " + strings.Join(missing, ", ")
}

func digest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, ch := range value {
		digit := ch >= '0' && ch <= '9'
		lowerHex := ch >= 'a' && ch <= 'f'
		if !digit && !lowerHex {
			return false
		}
	}
	return true
}

func observe(ctx context.Context, c configuration) (result summary, code int) {
	started := time.Now()
	result = summary{Version: 1, Status: "not_matched"}
	if c.collection.binary != "" {
		result.Version, result.Collector = 2, &observation{}
	}
	if c.advance.enabled {
		result.Version, result.Watch = 3, &observation{}
	}
	fail := func(category string, status int) (summary, int) {
		result.Status, result.Category, result.CheckedTargets = "not_matched", &category, 0
		return result, status
	}
	defer func() { result.ElapsedNS = time.Since(started).Nanoseconds() }()
	if ctx.Err() != nil {
		return fail("cancelled", 2)
	}
	// Resolve supplied paths without PATH lookup. Regular-file checks and byte
	// pins do not authenticate their source or close replacement races: callers
	// must protect the directory, executables and all selected trust/state files.
	paths := []*string{&c.verifier, &c.consumer, &c.anchor, &c.profile, &c.schedule, &c.state, &c.expectations}
	if c.collection.binary == "" {
		paths = append(paths, &c.bundle)
	} else {
		paths = append(paths, &c.collection.binary)
	}
	for _, path := range paths {
		absolute, ok := regularPath(*path)
		if !ok {
			return fail("input_unavailable", 70)
		}
		*path = absolute
	}
	if !binaryMatches(c.verifier, c.verifierHash) || !binaryMatches(c.consumer, c.consumerHash) ||
		(c.collection.binary != "" && !binaryMatches(c.collection.binary, c.collection.hash)) {
		return fail("binary_mismatch", 2)
	}
	expected, ok := readExpectations(c.expectations)
	if !ok {
		return fail("input_unavailable", 70)
	}
	base, ok := privateDirectory(c.privateDir)
	if !ok {
		return fail("input_unavailable", 70)
	}
	private, err := os.MkdirTemp(base, "block-observation-")
	if err != nil {
		return fail("input_unavailable", 70)
	}
	// Cleanup precedes the final summary. Failure cannot leave a matched result;
	// raw private reports are never printed. Abrupt termination can leave files.
	defer func() {
		if os.RemoveAll(private) != nil {
			result, code = fail("cleanup_failure", 70)
		}
	}()
	expectedPath, reportPath := filepath.Join(private, "expectations.json"), filepath.Join(private, "query.json")
	if os.WriteFile(expectedPath, expected, 0o600) != nil {
		return fail("input_unavailable", 70)
	}
	if c.advance.enabled {
		// The explicit watch can save header state even if a later observation
		// fails. Never roll it back, retry, or infer inclusion from its output.
		// The retained-only query and strict consumer still check the caller's
		// independently selected complete tip/context/targets after this tick.
		watched := runProcessOutput(ctx, c.verifier, advanceArguments(c), maxReportBytes, c.timeout, io.Discard)
		watchObservation := watched.observation
		result.Watch = &watchObservation
		if watched.category != "" {
			return fail(watched.category, watched.code)
		}
	}
	if c.collection.binary != "" {
		c.bundle = filepath.Join(private, "candidate.json")
		collected := collectBundle(ctx, c, c.bundle)
		// Keep independently owned observation metadata in the summary.
		collectorObservation := collected.observation
		result.Collector = &collectorObservation
		if collected.category != "" {
			return fail(collected.category, collected.code)
		}
	}
	args := []string{c.command, "--json", "--retained-only", "--genesis-config", c.anchor, "--protocol-profile", c.profile,
		"--schedule", c.schedule, "--state", c.state, "--expect-context", c.pin, "--window", c.window, "--retain-headers", c.retention, c.bundle}
	query := stageQueryReport(ctx, c.verifier, args, reportPath, c.timeout)
	result.Verifier = query.observation
	if query.category != "" {
		return fail(query.category, query.code)
	}
	consumer := runProcess(ctx, c.consumer, []string{"--report", reportPath, "--expectations", expectedPath, "--verifier-exit-code", "0"}, maxSummaryBytes, c.timeout)
	result.Consumer = consumer.observation
	if consumer.category != "" && (consumer.category != "process_failure" || consumer.ExitCode == nil || *consumer.ExitCode != 2) {
		return fail(consumer.category, consumer.code)
	}
	matched, category, count := matchSummary(consumer.stdout, consumer.ExitCode)
	if !matched {
		return fail(category, 2)
	}
	result.Status, result.Category, result.CheckedTargets = "matched", nil, count
	return result, 0
}

// absolutePath is filepath.Abs without removing ".." as text. On Unix,
// "link/.." leaves the directory that the link names, so shortening the text
// could select another file than a child would open for the same argument.
func absolutePath(path string) (string, error) {
	if runtime.GOOS == "windows" {
		return filepath.Abs(path)
	}
	if !filepath.IsAbs(path) {
		// Getwd can return a $PWD that contains links.
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		if wd, err = filepath.EvalSymlinks(wd); err != nil {
			return "", err
		}
		path = wd + "/" + path
	}
	// A trailing "/" or "/." must not step through a final link: callers
	// refuse one.
	for len(path) > 1 && (strings.HasSuffix(path, "/") || strings.HasSuffix(path, "/.")) {
		path = path[:len(path)-1]
	}
	return path, nil
}

func regularPath(path string) (string, bool) {
	absolute, err := absolutePath(path)
	if err != nil {
		return "", false
	}
	info, err := os.Lstat(absolute)
	return absolute, err == nil && info.Mode().IsRegular()
}

// privateDirectory accepts a directory that is not a link itself. Later joins
// shorten the path as text, so on Unix its parents are resolved here.
func privateDirectory(path string) (string, bool) {
	absolute, err := absolutePath(path)
	if err != nil {
		return "", false
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", false
	}
	if runtime.GOOS != "windows" {
		absolute, err = filepath.EvalSymlinks(absolute)
	}
	return absolute, err == nil
}

func binaryMatches(path, expected string) bool {
	return binaryMatchesWithOpen(path, expected, openPreflightInput)
}

func binaryMatchesWithOpen(path, expected string, openFile func(string) (*os.File, error)) bool {
	f, _, err := checkedPreflightInput(path, maxBinaryBytes, openFile)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBinaryBytes+1))
	return err == nil && n <= maxBinaryBytes && hex.EncodeToString(h.Sum(nil)) == expected
}

func readExpectations(path string) ([]byte, bool) {
	return readExpectationsWithOpen(path, openPreflightInput)
}

func readExpectationsWithOpen(path string, openFile func(string) (*os.File, error)) ([]byte, bool) {
	f, size, err := checkedPreflightInput(path, maxExpectationsBytes, openFile)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	raw, err := readExpectationBytes(f, maxExpectationsBytes, size)
	return raw, err == nil && len(raw) <= maxExpectationsBytes
}

func matchSummary(raw []byte, actual *int64) (bool, string, int) {
	var value consumption
	if json.Unmarshal(raw, &value) != nil {
		return false, "invalid_summary", 0
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) || value.Version != 1 || actual == nil {
		return false, "invalid_summary", 0
	}
	if *actual == 0 && value.Status == "matched" && value.Category == nil && value.CheckedTargets >= 1 && value.CheckedTargets <= 256 {
		return true, "", value.CheckedTargets
	}
	if *actual == 2 && value.Status == "not_matched" && value.Category != nil && value.CheckedTargets == 0 &&
		slices.Contains([]string{"invalid_expectations", "invalid_report", "report_mismatch", "trust_mismatch", "target_mismatch", "guarantee_mismatch", "process_failure"}, *value.Category) {
		return false, *value.Category, 0
	}
	return false, "consumer_failure", 0
}
