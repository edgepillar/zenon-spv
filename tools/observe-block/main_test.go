package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func selectedArguments() []string {
	args := []string{}
	for _, name := range []string{"verifier", "consumer", "genesis-config", "protocol-profile", "schedule", "state", "bundle", "expectations", "private-dir"} {
		args = append(args, "--"+name, "PRIVATE_"+name)
	}
	for _, name := range []string{"verifier-sha256", "consumer-sha256", "expect-context"} {
		args = append(args, "--"+name, strings.Repeat("a", 64))
	}
	return append(args, "--command", "verify-segment", "--window", "low", "--retain-headers", "16")
}

func TestExplicitConfiguration(t *testing.T) {
	args := selectedArguments()
	if c, ok := parseConfiguration(args); !ok || c.timeout != 30*time.Second {
		t.Fatal("complete explicit selection refused")
	}
	for i := 0; i < len(args); i += 2 {
		without := append(slices.Clone(args[:i]), args[i+2:]...)
		without = append(without, "--timeout", "1s")
		if c, ok := parseConfiguration(without); ok || !strings.Contains(c.problem, "missing ") || !strings.Contains(c.problem, args[i]) {
			t.Fatalf("without %s: %t, %s", args[i], ok, c.problem)
		}
		duplicate := append(slices.Clone(args), args[i:i+2]...)
		if c, ok := parseConfiguration(duplicate); ok || c.problem != args[i]+" is repeated or empty" {
			t.Fatalf("repeated %s: %t, %s", args[i], ok, c.problem)
		}
	}
	for _, tc := range []struct {
		extra []string
		want  string
	}{
		{[]string{"--timeout", "0"}, "--timeout must"}, {[]string{"--timeout", "-1s"}, "--timeout must"}, {[]string{"--timeout", "61s"}, "--timeout must"},
		{[]string{"--timeout", "PRIVATE"}, "--timeout must"}, {[]string{"--timeout", "1s", "--timeout", "1s"}, "--timeout must"},
		{[]string{"--timeout", "1s", "--PRIVATE", "PRIVATE"}, "unknown option"}, {[]string{"--timeout"}, "unknown option, or an option without a value"},
		{[]string{"PRIVATE_POSITIONAL"}, "an argument belongs to no option"}, {[]string{"--help"}, "missing --verifier, --consumer, "},
	} {
		if c, ok := parseConfiguration(append(slices.Clone(args), tc.extra...)); ok || !strings.HasPrefix(c.problem, tc.want) || strings.Contains(c.problem, "PRIVATE") {
			t.Fatalf("%v: %t, %s", tc.extra, ok, c.problem)
		}
	}
	for _, tc := range []struct{ option, value string }{
		{"--command", "watch"}, {"--window", "PRIVATE"}, {"--retain-headers", "0"}, {"--retain-headers", "6"},
		{"--retain-headers", "4097"}, {"--retain-headers", "16.0"}, {"--expect-context", strings.Repeat("A", 64)}, {"--consumer-sha256", ""},
	} {
		changed := slices.Clone(args)
		changed[slices.Index(changed, tc.option)+1] = tc.value
		var out, diagnostics bytes.Buffer
		if run(context.Background(), changed, &out, &diagnostics) != 64 || out.Len() != 0 || strings.Contains(diagnostics.String(), "PRIVATE") ||
			!strings.HasPrefix(diagnostics.String(), "observe-block: "+tc.option+" ") {
			t.Fatalf("invalid %s executed, leaked private input or was not named: %s", tc.option, &diagnostics)
		}
	}
}

func TestSummaryRequiresActualCompletionAndFixedShape(t *testing.T) {
	success := []byte("{\"schema_version\":1,\"status\":\"matched\",\"category\":null,\"checked_targets\":1}\n")
	zero := int64(0)
	if ok, category, count := matchSummary(success, &zero); !ok || category != "" || count != 1 {
		t.Fatal("complete matched summary refused")
	}
	for _, status := range []int64{-1, 2, 64, 70, 4294967295} {
		if ok, _, count := matchSummary(success, &status); ok || count != 0 {
			t.Fatal("failed process promoted a successful diagnostic")
		}
	}
	if ok, _, _ := matchSummary(success, nil); ok {
		t.Fatal("missing process status accepted")
	}
	for _, raw := range []string{
		strings.Replace(string(success), `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1),
		strings.Replace(string(success), `"schema_version":1`, `"schema_version":1,"schema_vers\u0069on":1`, 1),
		strings.Replace(string(success), `"schema_version":1`, `"Schema_version":1`, 1),
		strings.Replace(string(success), `"schema_version":1`, `"schema_version":1,"PRIVATE":0`, 1),
		strings.Replace(string(success), `"checked_targets":1`, `"checked_targets":1.0`, 1),
		strings.Replace(string(success), `"checked_targets":1`, `"checked_targets":0`, 1),
		strings.Replace(string(success), `"checked_targets":1`, `"checked_targets":257`, 1),
		strings.Replace(string(success), `"category":null,`, "", 1), string(success) + "{}", "PRIVATE", "{}", "null",
	} {
		if ok, category, count := matchSummary([]byte(raw), &zero); ok || count != 0 || strings.Contains(category, "PRIVATE") {
			t.Fatal("ambiguous summary accepted or leaked")
		}
	}
	two := int64(2)
	for _, category := range []string{"invalid_expectations", "target_mismatch", "guarantee_mismatch", "trust_mismatch"} {
		raw, _ := json.Marshal(consumption{Version: 1, Status: "not_matched", Category: &category})
		if ok, got, count := matchSummary(append(raw, '\n'), &two); ok || got != category || count != 0 {
			t.Fatal("known refusal lost its fixed category")
		}
	}
	private := "PRIVATE_CATEGORY"
	raw, _ := json.Marshal(consumption{Version: 1, Status: "not_matched", Category: &private})
	if ok, got, _ := matchSummary(append(raw, '\n'), &two); ok || got != "consumer_failure" {
		t.Fatal("unknown category disclosed")
	}
}

func TestBoundedLocalInputs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "PRIVATE_EXPECTATIONS")
	raw := []byte("PRIVATE")
	if os.WriteFile(path, raw, 0o600) != nil {
		t.Fatal("cannot create private input")
	}
	h := sha256.Sum256(raw)
	if _, ok := regularPath(path); !ok || !binaryMatches(path, hex.EncodeToString(h[:])) || binaryMatches(path, strings.Repeat("0", 64)) {
		t.Fatal("regular input identity check failed")
	}
	if got, ok := readExpectations(path); !ok || !bytes.Equal(got, raw) {
		t.Fatal("bounded input bytes changed")
	}
	for _, invalid := range []string{dir, filepath.Join(dir, "absent")} {
		if _, ok := regularPath(invalid); ok {
			t.Fatal("nonregular input accepted")
		}
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err == nil {
		if _, ok := regularPath(link); ok {
			t.Fatal("symlinked selection accepted")
		}
	}
	if os.WriteFile(path, bytes.Repeat([]byte{'x'}, maxExpectationsBytes+1), 0o600) != nil {
		t.Fatal("cannot create size boundary")
	}
	if _, ok := readExpectations(path); ok {
		t.Fatal("oversized expectations accepted")
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal("cannot create binary size boundary")
	}
	err = f.Truncate(maxBinaryBytes + 1)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		t.Fatal("cannot create binary size boundary")
	}
	if binaryMatches(path, strings.Repeat("0", 64)) {
		t.Fatal("oversized binary accepted")
	}
}

// The observer must select the file and directory that its children would open.
func TestInputsFollowParentOfLinkedDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows resolves parent paths as text")
	}
	dir := t.TempDir()
	real, link := filepath.Join(dir, "real"), filepath.Join(dir, "link")
	for _, path := range []string{filepath.Join(real, "child"), filepath.Join(real, "private"), filepath.Join(dir, "private")} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(real, "child"), link); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{filepath.Join(real, "input"): "selected", filepath.Join(dir, "input"): "other"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.Stat(filepath.Join(real, "private"))
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(link)
	for _, parent := range []string{"..", link + "/.."} {
		path, ok := regularPath(parent + "/input")
		if !ok || !filepath.IsAbs(path) {
			t.Fatalf("%s/input was refused", parent)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != "selected" {
			t.Fatalf("%s/input selected another file: %q %v", parent, got, err)
		}
		base, ok := privateDirectory(parent + "/private")
		if !ok {
			t.Fatalf("%s/private was refused", parent)
		}
		// Later joins shorten the path, so it must no longer depend on links.
		if got, err := os.Stat(filepath.Join(base, ".")); err != nil || !os.SameFile(got, want) {
			t.Fatalf("%s/private selected another directory: %v", parent, err)
		}
	}
	for _, path := range []string{link, link + "/", link + "/.", "../input", "../absent"} {
		if _, ok := privateDirectory(path); ok {
			t.Fatalf("%s accepted as a private directory", path)
		}
	}
	// The current directory is not a link, even when it was entered through one.
	if base, ok := privateDirectory("."); !ok || filepath.Base(base) != "child" {
		t.Fatal("current directory refused")
	}

	// A run applies this check before it starts a child.
	input := filepath.Join(real, "input")
	hash := sha256.Sum256([]byte("selected"))
	args := selectedArguments()
	set := func(name, value string) { args[slices.Index(args, "--"+name)+1] = value }
	for _, name := range []string{"verifier", "consumer"} {
		set(name, input)
		set(name+"-sha256", hex.EncodeToString(hash[:]))
	}
	for _, name := range []string{"genesis-config", "protocol-profile", "schedule", "state", "bundle", "expectations"} {
		set(name, input)
	}
	for private, want := range map[string]string{link: "input_unavailable", filepath.Join(real, "private"): "process_unavailable"} {
		set("private-dir", private)
		var out bytes.Buffer
		run(context.Background(), args, &out, io.Discard)
		var result summary
		if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Category == nil || *result.Category != want {
			t.Fatalf("private directory %s: want %s, got %s", private, want, out.String())
		}
	}
}

type shortWriter struct{}

func (shortWriter) Write(raw []byte) (int, error) { return len(raw) - 1, nil }

func TestCancellationAndOutputFailureRemainPrivate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, diagnostics bytes.Buffer
	if code := run(ctx, selectedArguments(), &out, &diagnostics); code != 2 || diagnostics.Len() != 0 || bytes.Contains(out.Bytes(), []byte("PRIVATE")) {
		t.Fatal("cancelled observation executed or leaked")
	}
	var r summary
	if json.Unmarshal(out.Bytes(), &r) != nil || r.Status != "not_matched" || r.Category == nil || *r.Category != "cancelled" || r.Verifier.ExitCode != nil || r.Consumer.ExitCode != nil {
		t.Fatal("cancelled observation acquired completion")
	}
	if run(ctx, selectedArguments(), shortWriter{}, &diagnostics) != 70 || strings.Contains(diagnostics.String(), "PRIVATE") {
		t.Fatal("short output treated as success or leaked")
	}
}

// A real child test process exercises portable cancellation, output bounds,
// exit status and stream separation without shell scripts or network access.
func TestObservationProcessHelper(t *testing.T) {
	if os.Getenv("ZENON_OBSERVER_HELPER") != "1" {
		return
	}
	mode := os.Args[len(os.Args)-1]
	switch mode {
	case "success":
		_, _ = io.WriteString(os.Stdout, "ACCEPT\n")
	case "failed":
		_, _ = io.WriteString(os.Stdout, "ACCEPT\n")
		_, _ = io.WriteString(os.Stderr, "PRIVATE_DIAGNOSTIC\n")
		os.Exit(70)
	case "stdout limit":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte{'x'}, 4096))
	case "stderr limit":
		_, _ = os.Stderr.Write(bytes.Repeat([]byte{'x'}, 32768))
	case "sleep":
		time.Sleep(time.Minute)
	case "inherited pipe", "inherited stderr":
		binary, err := os.Executable()
		if err != nil {
			os.Exit(71)
		}
		child := exec.Command(binary, "-test.run=^TestObservationProcessHelper$", "--", "hold pipe")
		if mode == "inherited pipe" {
			child.Stdout = os.Stdout
		} else {
			child.Stderr = os.Stderr
			_, _ = io.WriteString(os.Stderr, "PRIVATE_COMPLETION_DIAGNOSTIC\n")
		}
		if child.Start() != nil {
			os.Exit(71)
		}
		_ = child.Process.Release()
		_, _ = io.WriteString(os.Stdout, "ACCEPT\n")
	case "hold pipe":
		time.Sleep(3 * time.Second)
	default:
		os.Exit(64)
	}
	os.Exit(0)
}

func TestObservationProcessBoundaries(t *testing.T) {
	t.Setenv("ZENON_OBSERVER_HELPER", "1")
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("cannot select helper binary")
	}
	for _, tc := range []struct {
		mode, category string
		timeout        time.Duration
	}{
		{"success", "", 5 * time.Second}, {"failed", "process_failure", 5 * time.Second},
		{"stdout limit", "output_limit", 5 * time.Second}, {"stderr limit", "output_limit", 5 * time.Second}, {"sleep", "timeout", 100 * time.Millisecond},
		{"inherited pipe", "output_incomplete", 5 * time.Second},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			r := runProcess(context.Background(), binary, []string{"-test.run=^TestObservationProcessHelper$", "--", tc.mode}, 32, tc.timeout)
			if r.category != tc.category || len(r.stdout) > 32 || r.ElapsedNS <= 0 {
				t.Fatal("process boundary disagreed with observation")
			}
			if tc.mode == "success" && (r.ExitCode == nil || *r.ExitCode != 0 || string(r.stdout) != "ACCEPT\n") {
				t.Fatal("successful process did not complete")
			}
			if tc.mode == "failed" && (r.ExitCode == nil || *r.ExitCode != 70 || r.StderrBytes == 0 || bytes.Contains(r.stdout, []byte("PRIVATE"))) {
				t.Fatal("actual failure or stream separation lost")
			}
			if tc.mode == "inherited pipe" && (r.ExitCode == nil || *r.ExitCode != 0 || string(r.stdout) != "ACCEPT\n" || r.code == 0) {
				t.Fatal("incomplete pipe delivery promoted successful process status")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := runProcess(ctx, binary, nil, 32, time.Second); r.category != "cancelled" || r.ExitCode != nil {
		t.Fatal("cancelled process acquired exit status")
	}
	if r := runProcess(context.Background(), filepath.Join(t.TempDir(), "PRIVATE_ABSENT"), nil, 32, time.Second); r.category != "process_unavailable" || r.ExitCode != nil {
		t.Fatal("failed start acquired exit status")
	}
}

func TestBoundedOutputDoesNotRetainDiagnostics(t *testing.T) {
	cancelled := false
	w := boundedOutput{limit: 10, cancel: func() { cancelled = true }}
	if n, err := w.Write([]byte("PRIVATE")); n != 7 || err != nil || w.buffer.Len() != 0 || w.observed != 7 {
		t.Fatal("diagnostics retained or counted incorrectly")
	}
	if _, err := w.Write([]byte("MORE")); err == nil || !cancelled || !w.exceeded {
		t.Fatal("diagnostic limit did not stop child")
	}
	if strconv.FormatInt(w.observed, 10) != "11" {
		t.Fatal("observed bytes did not include violating write")
	}
}

// A child can exit zero while an inherited stdout or stderr pipe stays open.
// Both in-memory and file-staged query output must refuse incomplete delivery.
func TestObservationOutputCompletion(t *testing.T) {
	t.Setenv("ZENON_OBSERVER_HELPER", "1")
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("cannot select helper binary")
	}
	for _, mode := range []string{"inherited pipe", "inherited stderr"} {
		for _, staged := range []bool{false, true} {
			name := strings.ReplaceAll(mode, " ", "_") + "_memory"
			if staged {
				name = strings.ReplaceAll(mode, " ", "_") + "_staged"
			}
			t.Run(name, func(t *testing.T) {
				args := []string{"-test.run=^TestObservationProcessHelper$", "--", mode}
				var result processResult
				if staged {
					path := filepath.Join(t.TempDir(), "PRIVATE_QUERY_REPORT")
					result = stageQueryReport(context.Background(), binary, args, path, 5*time.Second)
					raw, err := os.ReadFile(path)
					if err != nil || string(raw) != "ACCEPT\n" || len(result.stdout) != 0 {
						t.Fatal("staged incomplete output lost its bounded file contract")
					}
				} else {
					result = runProcess(context.Background(), binary, args, 32, 5*time.Second)
					if string(result.stdout) != "ACCEPT\n" {
						t.Fatal("memory output did not retain exact bounded stdout")
					}
				}
				if result.category != "output_incomplete" || result.code != 2 || result.ExitCode == nil ||
					*result.ExitCode != 0 || result.StdoutBytes != 7 || result.ElapsedNS <= 0 ||
					bytes.Contains(result.stdout, []byte("PRIVATE")) ||
					(mode == "inherited stderr") != (result.StderrBytes > 0) {
					t.Fatal("incomplete output accepted or lost private fixed failure classification")
				}
				// Preserve only fixed completion facts in a failed public observation.
				// A zero child exit alone cannot identify the incomplete stream.
				encoded, err := json.Marshal(result.observation)
				var fields map[string]json.RawMessage
				var completion map[string]bool
				if err != nil || json.Unmarshal(encoded, &fields) != nil || len(fields) != 5 ||
					json.Unmarshal(fields["incomplete_output"], &completion) != nil || len(completion) != 3 ||
					completion["stdout_eof"] != (mode == "inherited stderr") ||
					completion["stderr_eof"] != (mode == "inherited pipe") || !completion["wait_delay_expired"] {
					t.Fatal("incomplete observation lost fixed per-stream EOF or actual wait-delay evidence")
				}
				record, err := json.Marshal(struct {
					ID          string `json:"id"`
					Category    string `json:"category"`
					RefusalExit int    `json:"refusal_exit"`
					ChildExit   int64  `json:"actual_child_exit"`
					StdoutBytes int64  `json:"stdout_bytes"`
					StderrBytes int64  `json:"stderr_bytes"`
				}{name, result.category, result.code, *result.ExitCode, result.StdoutBytes, result.StderrBytes})
				if err != nil {
					t.Fatal("cannot encode fixed completion observation")
				}
				t.Logf("observer-output-completion-observation %s", record)
			})
		}
	}
}

// Exit zero alone must not turn an unusual summary into a match.
func TestSummaryFieldsMustAgreeWithTheExit(t *testing.T) {
	zero, reason := int64(0), "target_mismatch"
	for name, tc := range map[string]struct {
		summary consumption
		matched bool
	}{
		"one target":     {consumption{Version: 1, Status: "matched", CheckedTargets: 1}, true},
		"most targets":   {consumption{Version: 1, Status: "matched", CheckedTargets: 256}, true},
		"version":        {consumption{Version: 2, Status: "matched", CheckedTargets: 1}, false},
		"other status":   {consumption{Version: 1, Status: "not_matched", CheckedTargets: 1}, false},
		"with a reason":  {consumption{Version: 1, Status: "matched", Category: &reason, CheckedTargets: 1}, false},
		"no targets":     {consumption{Version: 1, Status: "matched"}, false},
		"above the most": {consumption{Version: 1, Status: "matched", CheckedTargets: 257}, false},
	} {
		raw, err := json.Marshal(tc.summary)
		if err != nil {
			t.Fatal(err)
		}
		if matched, _, count := matchSummary(append(raw, '\n'), &zero); matched != tc.matched || (count != 0) != tc.matched {
			t.Errorf("%s: matched %v with %d targets", name, matched, count)
		}
	}
}
