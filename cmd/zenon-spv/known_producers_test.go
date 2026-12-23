// SPDX-License-Identifier: MIT

package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/edgepillar/zenon-spv"
	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

// producerListFile writes a schedule file that names these producers. Its heights are
// earlier than those of the test headers, which must not matter.
func producerListFile(t *testing.T, chainID uint64, producers ...chain.Address) (string, chain.Hash) {
	t.Helper()
	var entries []verify.ProducerEntry
	for i, producer := range producers {
		entries = append(entries, verify.ProducerEntry{Height: 2 + uint64(i), TimestampUnix: 10 + uint64(i), ProducingAddr: producer})
	}
	schedule, err := verify.NewProducerSchedule(chainID, []verify.ProducerCoverage{{FromHeight: 2, ThroughHeight: 1 + uint64(len(producers))}}, entries, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "PRIVATE_LIST.json")
	writeQueryJSON(t, path, schedule)
	return path, schedule.ScheduleHash
}

// All recorded headers have one producer, so only a minimum of one can be reached.
func TestProofCommandsWaitForKnownProducers(t *testing.T) {
	f := nodeRetainedQueryFixture(t, true)
	real := chain.PubKeyToAddress(f.headers[0].PublicKey)
	other := real
	other[5] ^= 1
	both, hash := producerListFile(t, f.anchor.ChainID, real, other, real)
	unknown, _ := producerListFile(t, f.anchor.ChainID, other)
	elsewhere, _ := producerListFile(t, f.anchor.ChainID+1, real)
	extended := f.bundle
	extended.Headers = f.headers
	extendedPath := filepath.Join(t.TempDir(), "extended.json")
	writeQueryJSON(t, extendedPath, extended)
	fresh := append(slices.Clone(f.args[:2]), f.args[4:]...) // without --state

	for _, command := range []string{"verify-commitment", "verify-segment"} {
		for mode, base := range map[string][]string{"retained": append(slices.Clone(f.args), "--retained-only"), "fresh": fresh} {
			bundlePath, rows := f.bundlePath, 5
			if mode == "fresh" {
				bundlePath, rows = extendedPath, 6 // the first one is about the headers
			}
			with := func(args ...string) []string { return append(append(slices.Clone(base), args...), bundlePath) }
			name := mode + " " + command

			r := readVerificationReport(t, command, with("--known-producers", both, "--min-known-producers", "1"), 0)
			assertReportOutcome(t, r, "ACCEPT")
			if c := r.Context; c == nil || c.SchemaVersion != 3 || c.KnownProducers == nil || c.KnownProducers.ScheduleHash != hash || c.KnownProducers.Minimum != 1 ||
				len(r.Results) != rows || !slices.Contains(r.StateTrust, verify.TrustKnownProducers) {
				t.Errorf("%s: %+v", name, r)
			}
			for _, row := range r.Results {
				if inclusion := row.Reference.Scope != "headers"; slices.Contains(row.TrustAssumptions, verify.TrustKnownProducers) != inclusion {
					t.Errorf("%s: %+v", name, row)
				}
			}

			for _, args := range [][]string{with("--known-producers", both, "--min-known-producers", "2"), with("--known-producers", unknown, "--min-known-producers", "1")} {
				r := readVerificationReport(t, command, args, 2)
				assertReportOutcome(t, r, "REFUSED")
				inclusions := r.Results[len(r.Results)-5:]
				for i, row := range inclusions {
					want := "ReasonTooFewKnownProducers"
					if command == "verify-segment" && i > 0 {
						want = "ReasonParentNotAccepted" // the blocks of an account follow each other
					}
					if row.Outcome != "REFUSED" || row.Reason != want || len(row.Proven) != 0 || len(row.TrustAssumptions) != 0 {
						t.Errorf("%s: %+v", name, row)
					}
				}
			}
			_, text, _ := captureSetupRun(t, func() int {
				return runVerification(command, with("--known-producers", unknown, "--min-known-producers", "1"), os.Stdout, os.Stderr)
			})
			if !strings.Contains(text, "ReasonTooFewKnownProducers") || !strings.Contains(text, "fewer than 1 known producers support momentum 4003") {
				t.Errorf("%s: %s", name, text)
			}

			for problem, args := range map[string][]string{
				"no file":       with("--known-producers", "PRIVATE_MISSING"),
				"ten of two":    with("--known-producers", both),
				"another chain": with("--known-producers", elsewhere, "--min-known-producers", "1"),
			} {
				if r := readVerificationReport(t, command, args, 70); r.Error == nil || r.Error.Stage != "known_producers" || r.Outcome != nil || len(r.Results) != 0 {
					t.Errorf("%s, %s: %+v", name, problem, r)
				}
			}
			for _, args := range [][]string{
				with("--known-producers", ""), with("--min-known-producers", "1"),
				with("--known-producers", both, "--min-known-producers", "0"), with("--known-producers", both, "--min-known-producers", "x"),
			} {
				if r := readVerificationReport(t, command, args, 64); r.Error == nil || r.Error.Stage != "arguments" || r.Outcome != nil {
					t.Errorf("%s, %v: %+v", name, args[len(base):], r)
				}
			}
		}
	}

	// Ten different producers are required if no number is given, and 010 is ten as well.
	var addresses []chain.Address
	for i := range 10 {
		addresses = append(addresses, chain.Address{0, byte(i + 1)})
	}
	nine, _ := producerListFile(t, f.anchor.ChainID, addresses[:9]...)
	ten, _ := producerListFile(t, f.anchor.ChainID, addresses...)
	settings := append(slices.Clone(fresh), "--retain-headers", "16")
	for _, args := range [][]string{{ten}, {ten, "--min-known-producers", "010"}} {
		r := configurationJSON(t, append(append(slices.Clone(settings), "--known-producers"), args...), 0)
		if r.Context.KnownProducers == nil || r.Context.KnownProducers.Minimum != 10 {
			t.Errorf("%v: %+v", args[1:], r.Context.KnownProducers)
		}
	}
	if r := configurationJSON(t, append(slices.Clone(settings), "--known-producers", nine), 70); r.Error.Stage != "known_producers" {
		t.Errorf("ten of nine: %+v", r.Error)
	}
	// Another depth or a producer schedule does not switch the check off.
	var entries []verify.ProducerEntry
	for _, h := range f.headers {
		entries = append(entries, verify.ProducerEntry{Height: h.Height, TimestampUnix: h.TimestampUnix, ProducingAddr: real})
	}
	first, last := f.headers[0].Height, f.headers[len(f.headers)-1].Height
	schedule, err := verify.NewProducerSchedule(f.anchor.ChainID, []verify.ProducerCoverage{{FromHeight: first, ThroughHeight: last}}, entries, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	schedulePath := filepath.Join(t.TempDir(), "schedule.json")
	writeQueryJSON(t, schedulePath, schedule)
	for list, code := range map[string]int{both: 0, unknown: 2} {
		readVerificationReport(t, "verify-segment", append(slices.Clone(fresh), "--schedule", schedulePath, "--known-producers", list, "--min-known-producers", "1", extendedPath), code)
	}
	r := configurationJSON(t, append(slices.Clone(fresh), "--window", "medium", "--known-producers", both, "--min-known-producers", "1"), 0)
	if r.Context.KnownProducers == nil || r.Context.Policy.W != 60 {
		t.Errorf("--window medium: %+v", r.Context)
	}

	// Headers need no support, so the option would do nothing there.
	if r := readVerificationReport(t, "verify-headers", append(slices.Clone(fresh), "--known-producers", both, "--min-known-producers", "1", extendedPath), 64); r.Error == nil || r.Error.Stage != "arguments" {
		t.Errorf("verify-headers: %+v", r)
	}
	// A refused block does not save the headers that came with it.
	statePath := filepath.Join(t.TempDir(), "new.json")
	args := append(slices.Clone(fresh), "--state", statePath, "--known-producers", unknown, "--min-known-producers", "1", extendedPath)
	if r := readVerificationReport(t, "verify-segment", args, 2); r.Persistence != "not_attempted" {
		t.Errorf("persistence: %s", r.Persistence)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Errorf("the state was saved: %v", err)
	}
}

func TestKnownProducersArePartOfTheSettings(t *testing.T) {
	f := nodeRetainedQueryFixture(t, true)
	list, hash := producerListFile(t, f.anchor.ChainID, chain.PubKeyToAddress(f.headers[0].PublicKey))
	settings := append(slices.Clone(f.args[:2]), f.args[4:]...)
	option := []string{"--known-producers", list, "--min-known-producers", "1"}

	report := configurationJSON(t, append(slices.Clone(settings), option...), 0)
	if c := report.Context; c == nil || c.Fingerprint == nil || c.KnownProducers == nil || c.KnownProducers.ScheduleHash != hash || !slices.Contains(report.Trust, verify.TrustKnownProducers) {
		t.Fatalf("%+v", report)
	}
	pin := []string{"--expect-context", hex.EncodeToString(report.Context.Fingerprint[:])}
	query := append(append(slices.Clone(f.args), "--retained-only"), pin...)
	assertReportOutcome(t, readVerificationReport(t, "verify-segment", append(append(slices.Clone(query), option...), f.bundlePath), 0), "ACCEPT")
	if r := readVerificationReport(t, "verify-segment", append(slices.Clone(query), f.bundlePath), 70); r.Error == nil || r.Error.Stage != "context_pin" {
		t.Errorf("without the option: %+v", r)
	}
	if r := inspectionJSON(t, append(append(slices.Clone(f.args), pin...), option...), 0); r.Context.KnownProducers == nil {
		t.Errorf("inspect-state: %+v", r.Context)
	}

	// A Go application gets the same fingerprint from the same files.
	var files [][]byte
	for _, path := range []string{f.args[1], f.args[5], list} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, raw)
	}
	anchor, err := spv.ParseGenesisConfigJSON(files[0])
	if err != nil {
		t.Fatal(err)
	}
	opts := spv.VerifyOptions{ProtocolProfileJSON: files[1], KnownProducersJSON: files[2], MinKnownProducers: 1}
	if public, err := spv.ContextFingerprint(anchor, opts); err != nil || public != [32]byte(*report.Context.Fingerprint) {
		t.Errorf("public fingerprint %x differs from %x: %v", public, *report.Context.Fingerprint, err)
	}

	for _, args := range [][]string{{"--known-producers", ""}, {"--min-known-producers", "1"}, {"--known-producers", list, "--min-known-producers", "0"}} {
		if r := configurationJSON(t, append(slices.Clone(settings), args...), 64); r.Error.Stage != "arguments" {
			t.Errorf("%v: %+v", args, r.Error)
		}
	}
	if r := configurationJSON(t, append(slices.Clone(settings), "--known-producers", list), 70); r.Error.Stage != "known_producers" {
		t.Errorf("ten of one: %+v", r.Error)
	}
}
