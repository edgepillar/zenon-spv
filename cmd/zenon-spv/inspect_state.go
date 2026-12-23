package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

const inspectStateUsage = "Usage: zenon-spv inspect-state --state <path> [--genesis-config <path>] [--window {low|medium|high}] [--retain-headers <K>] [--protocol-profile <path>] [--schedule <path>] [--known-producers <path>] [--min-known-producers <N>] [--height <momentum>] [--expect-context <64-hex>] [--json]\n"

// Inspection deliberately has no ACCEPT outcome or proven guarantees. It
// describes a trusted local snapshot under explicitly selected settings.
type stateInspectionReport struct {
	SchemaVersion uint32                      `json:"schema_version"`
	Command       string                      `json:"command"`
	Status        string                      `json:"status"`
	ExitCode      int                         `json:"exit_code"`
	Reason        *string                     `json:"reason"`
	Error         *reportError                `json:"error"`
	Persistence   string                      `json:"persistence"`
	Context       *verify.VerificationContext `json:"verification_context"`
	Window        *verify.RetainedSummary     `json:"retained_window"`
	Momentum      *verify.RetainedMomentum    `json:"momentum,omitempty"` // only with --height
	Known         *knownProducersReport       `json:"known_producers,omitempty"`
	StateTrust    []verify.TrustAssumption    `json:"state_trust"`
	Caveats       []string                    `json:"caveats"`
	refusalHint   string
	stateHint     string
}

// momentumHeight is the value of an optional flag. flag.Uint64 would read 010 as 8.
type momentumHeight struct {
	height   uint64
	selected bool
}

func (m *momentumHeight) String() string { return strconv.FormatUint(m.height, 10) }

func (m *momentumHeight) Set(raw string) error {
	height, err := strconv.ParseUint(raw, 10, 64)
	if err == nil {
		m.height, m.selected = height, true
	}
	return err
}

// knownProducersReport is only present if --known-producers is. ThroughHeight is null
// if no retained momentum has the required support.
type knownProducersReport struct {
	ScheduleHash  chain.Hash `json:"schedule_hash"`
	Listed        int        `json:"listed"`
	Active        int        `json:"active"`
	Required      int        `json:"required"`
	ThroughHeight *uint64    `json:"through_height"`
}

// inspectionHints name the usual causes of an error in the text reports of
// inspect-state and inspect-config. The error itself can contain a path or another
// private value.
var inspectionHints = map[string]string{
	"arguments":        "see --help",
	"genesis":          "the anchor cannot be read or is invalid",
	"protocol_profile": "the activation profile cannot be read or does not fit the anchor",
	"schedule":         "the producer schedule cannot be read or is for another chain",
	"known_producers":  "the list of known producers cannot be read or is for another chain, or more producers are required than the list or the retained headers can show",
	"configuration":    "the anchor differs from the built-in checkpoint at its height",
	"state":            "the file is unreadable or damaged",
	"context_pin":      "the settings do not have the expected fingerprint",
}

// stateHint tells a sound file that needs other settings from a damaged one.
func stateHint(err error) string {
	switch {
	case errors.Is(err, verify.ErrRetentionRequired):
		return "the state was saved with --retain-headers, so this command needs that option too"
	case errors.Is(err, verify.ErrStateAnchorMismatch):
		return "the state was saved with another anchor"
	case errors.Is(err, verify.ErrProtocolProfileMismatch):
		return "the state was saved with another activation profile, or without one"
	default:
		return inspectionHints["state"]
	}
}

func runInspectState(args []string, stdout, stderr io.Writer) int {
	report := stateInspectionReport{SchemaVersion: 1, Command: "inspect-state",
		Persistence: "read_only", StateTrust: []verify.TrustAssumption{},
		Caveats: []string{
			"Inspection describes a trusted local snapshot, not a proof result.",
			"No network freshness, canonicality, consensus finality, or state-value inclusion is established.",
			"File provenance and evicted ancestry remain external trust assumptions.",
		}}
	fs := flag.NewFlagSet("inspect-state", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	statePath := fs.String("state", "", "existing trusted state file")
	genesisPath := fs.String("genesis-config", "", "explicit genesis trust root")
	profilePath := fs.String("protocol-profile", "", "operator-attested activation profile")
	schedulePath := fs.String("schedule", "", "operator-attested producer schedule")
	known := registerKnownProducers(fs)
	var momentum momentumHeight
	fs.Var(&momentum, "height", "also report the hash and the time of this retained momentum")
	tier := fs.String("window", "low", "policy window: low | medium | high")
	retainHeaders := fs.String("retain-headers", "", "explicit retained header capacity K (W < K <= 4096)")
	jsonOutput := fs.Bool("json", false, "emit a versioned inspection report")
	expectedContext := registerContextPin(fs)
	selections := registerSelectionGuards(fs)
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return writeInspectionOutput(stdout, stderr, []byte(inspectStateUsage), 0)
	} else if err != nil || selections() != nil || fs.NArg() != 0 || *statePath == "" || known.incomplete() {
		report.Error = &reportError{Stage: "arguments", Category: "usage"}
		return finishInspection(report, 64, *jsonOutput, stdout, stderr)
	}
	pin, err := parseContextPin(expectedContext)
	if err != nil {
		report.Error = &reportError{Stage: "arguments", Category: "usage"}
		return finishInspection(report, 64, *jsonOutput, stdout, stderr)
	}
	policy, err := parseWindowPolicy(*tier)
	if err == nil {
		err = configureRetention(fs, *retainHeaders, &policy)
	}
	if err != nil {
		report.Error = &reportError{Stage: "arguments", Category: "usage"}
		return finishInspection(report, 64, *jsonOutput, stdout, stderr)
	}
	code := inspectTrustedState(&report, *statePath, *genesisPath, *profilePath, *schedulePath, known, momentum, policy, pin)
	return finishInspection(report, code, *jsonOutput, stdout, stderr)
}

func inspectTrustedState(report *stateInspectionReport, statePath, genesisPath, profilePath, schedulePath string, known knownProducerFlags, momentum momentumHeight, policy verify.Policy, pin *chain.Hash) int {
	fail := func(stage string) int {
		report.Error = &reportError{Stage: stage, Category: "operational"}
		return 70
	}
	anchor, err := loadGenesis(genesisPath)
	if err != nil {
		return fail("genesis")
	}
	if err := configureProtocolProfile(&policy, profilePath, anchor); err != nil {
		return fail("protocol_profile")
	}
	opts := verify.VerifyOptions{Policy: policy}
	if schedulePath != "" {
		schedule, err := verify.LoadProducerSchedule(schedulePath)
		if err != nil || schedule.ChainID != anchor.ChainID {
			return fail("schedule")
		}
		opts.ProducerAuth = verify.ProducerAuthOptions{Mode: verify.ProducerAuthRequired,
			Authorizer: verify.NewScheduleAuthorizer(schedule)}
	}
	if opts.KnownProducers, err = known.load(anchor, policy); err != nil {
		return fail("known_producers")
	}
	if _, err := verify.NewVerifiedState(anchor, opts); err != nil {
		return fail("configuration")
	}
	state, err := verify.LoadTrustedState(statePath, anchor, opts)
	if err != nil {
		var authorization *verify.StateAuthorizationError
		if errors.As(err, &authorization) {
			reason := authorization.Result.Reason.String()
			report.Reason = &reason
			return outcomeExitCode(authorization.Result.Outcome)
		}
		report.stateHint = stateHint(err)
		return fail("state")
	}
	if pin != nil {
		if err := state.RequireContextFingerprint(*pin); err != nil {
			return fail("context_pin")
		}
	}
	if state.Empty() {
		reason := verify.ReasonMissingEvidence.String()
		report.Reason, report.refusalHint = &reason, "there is no state at this path"
		return 2
	}
	context, err := state.VerificationContext()
	if err != nil {
		return fail("context")
	}
	window, err := state.RetainedSummary()
	if err != nil {
		return fail("state")
	}
	if momentum.selected {
		retained, ok := state.RetainedMomentum(momentum.height)
		if !ok {
			reason := verify.ReasonHeightOutOfWindow.String()
			report.Reason = &reason
			report.refusalHint = fmt.Sprintf("the state holds the momentums from %d to %d", window.Oldest.Height, window.Tip.Height)
			return 2
		}
		report.Momentum = &retained
	}
	if support, ok := state.ProducerSupport(); ok {
		report.Known = &knownProducersReport{ScheduleHash: context.KnownProducers.ScheduleHash,
			Listed: support.Listed, Active: support.Active, Required: support.Required}
		if support.ThroughHeight != 0 {
			report.Known.ThroughHeight = &support.ThroughHeight
		}
	}
	report.Context, report.Window = &context, &window
	report.StateTrust = append(report.StateTrust, state.TrustAssumptions()...)
	return 0
}

func finishInspection(report stateInspectionReport, code int, jsonOutput bool, stdout, stderr io.Writer) int {
	report.ExitCode = code
	switch code {
	case 0:
		report.Status = "inspected"
	case 1:
		report.Status = "rejected"
	case 2:
		report.Status = "refused"
	default:
		report.Status = "error"
	}
	if jsonOutput {
		raw, err := json.Marshal(report)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "inspect-state: cannot encode report")
			return 70
		}
		return writeInspectionOutput(stdout, stderr, append(raw, '\n'), code)
	}
	var text bytes.Buffer
	if code != 0 {
		fmt.Fprintf(&text, "inspect-state: %s", report.Status)
		if report.Reason != nil {
			fmt.Fprintf(&text, " %s", *report.Reason)
		}
		if report.refusalHint != "" {
			fmt.Fprintf(&text, ": %s", report.refusalHint)
		}
		if report.Error != nil {
			fmt.Fprintf(&text, " at %s (%s)", report.Error.Stage, report.Error.Category)
			hint := report.stateHint
			if hint == "" {
				hint = inspectionHints[report.Error.Stage]
			}
			if hint != "" {
				fmt.Fprintf(&text, ": %s", hint)
			}
		}
		fmt.Fprintln(&text)
		return writeInspectionOutput(stderr, stderr, text.Bytes(), code)
	}
	w := report.Window
	fmt.Fprintf(&text, "INSPECTED retained headers: %d/%d\noldest: %s\ntip: %s\n", w.Count, w.Capacity,
		momentumText(w.Oldest.Height, w.Oldest.Hash, w.OldestTimestampUnix),
		momentumText(w.Tip.Height, w.Tip.Hash, w.TipTimestampUnix))
	if m := report.Momentum; m != nil {
		fmt.Fprintf(&text, "momentum: %s\n", momentumText(m.Height, m.Hash, m.TimestampUnix))
	}
	if w.DepthEligible == nil {
		fmt.Fprintln(&text, "depth-eligible heights: none")
	} else {
		fmt.Fprintf(&text, "depth-eligible heights: %d..%d\n", w.DepthEligible.FromHeight, w.DepthEligible.ThroughHeight)
	}
	fmt.Fprintf(&text, "required depth: %d\nproducer authorization: %s\n", report.Context.Policy.W, report.Context.Producer.Mode)
	if k := report.Known; k != nil {
		through := "none"
		if k.ThroughHeight != nil {
			through = fmt.Sprintf("up to %d", *k.ThroughHeight)
		}
		fmt.Fprintf(&text, "known producers: %d listed, %d active\nheights supported by %d of them: %s\n", k.Listed, k.Active, k.Required, through)
	}
	for _, caveat := range report.Caveats {
		fmt.Fprintln(&text, caveat)
	}
	return writeInspectionOutput(stdout, stderr, text.Bytes(), code)
}

func momentumText(height uint64, hash chain.Hash, unix uint64) string {
	when := fmt.Sprintf("timestamp %d", unix)
	if t, ok := chain.UnixTime(unix); ok {
		when = t.Format(time.RFC3339)
	}
	return fmt.Sprintf("%d %x %s", height, hash, when)
}

func writeInspectionOutput(destination, diagnostics io.Writer, raw []byte, code int) int {
	n, err := destination.Write(raw)
	if err != nil || n != len(raw) {
		_, _ = fmt.Fprintln(diagnostics, "inspect-state: cannot write report")
		return 70
	}
	return code
}
