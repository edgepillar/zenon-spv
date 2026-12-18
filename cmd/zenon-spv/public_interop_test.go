package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/edgepillar/zenon-spv"
	"github.com/edgepillar/zenon-spv/internal/proof"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

// An operator can keep state with the CLI while a Go application reads it.
// docs/public-go-api.md promises that the application can read the same
// anchor file, spv.ContextFingerprint matches inspect-config, and a state
// saved by verify-headers opens with that pin.
func TestCLIStateAndSettingsOpenWithPublicAPI(t *testing.T) {
	fixtures := filepath.Join("..", "..", "examples", "verify-bundle", "testdata")
	profilePath, headersPath := filepath.Join(fixtures, "profile.json"), filepath.Join(fixtures, "headers.json")
	profileRaw, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	var profile verify.ProtocolProfile
	if err := json.Unmarshal(profileRaw, &profile); err != nil {
		t.Fatal(err)
	}
	headers, err := proof.LoadHeaderBundle(headersPath)
	if err != nil || len(headers.Headers) == 0 {
		t.Fatalf("fixture headers: %v", err)
	}
	dir := t.TempDir()
	anchorPath, statePath := filepath.Join(dir, "anchor.json"), filepath.Join(dir, "state.json")
	writeQueryJSON(t, anchorPath, profile.Anchor)
	settings := []string{"--genesis-config", anchorPath, "--protocol-profile", profilePath,
		"--window", "low", "--retain-headers", "16"}

	report := configurationJSON(t, settings, 0)
	if report.Context == nil || report.Context.Fingerprint == nil {
		t.Fatal("inspect-config reported no fingerprint")
	}
	cliPin := [32]byte(*report.Context.Fingerprint)
	anchorRaw, err := os.ReadFile(anchorPath)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := spv.ParseGenesisConfigJSON(anchorRaw)
	if err != nil || anchor != (spv.GenesisTrustRoot{ChainID: profile.Anchor.ChainID, Height: profile.Anchor.Height, HeaderHash: profile.Anchor.HeaderHash}) {
		t.Fatalf("public anchor %+v differs from the CLI anchor file: %v", anchor, err)
	}
	opts := spv.VerifyOptions{Policy: spv.Policy{RetainHeaders: 16}, ProtocolProfileJSON: profileRaw}
	if publicPin, err := spv.ContextFingerprint(anchor, opts); err != nil || publicPin != cliPin {
		t.Fatalf("public fingerprint %x differs from inspect-config %x: %v", publicPin, cliPin, err)
	}

	var stdout, stderr bytes.Buffer
	args := append([]string{"--state", statePath, "--expect-context", hex.EncodeToString(cliPin[:])}, settings...)
	if code := runVerification("verify-headers", append(args, headersPath), &stdout, &stderr); code != 0 {
		t.Fatalf("verify-headers exit %d: %s", code, stderr.String())
	}
	opts.ExpectedContext = &cliPin
	state, err := spv.LoadTrustedState(statePath, anchor, opts)
	if err != nil {
		t.Fatal(err)
	}
	last := headers.Headers[len(headers.Headers)-1]
	if height, hash, ok := state.Tip(); !ok || height != last.Height || hash != last.HeaderHash {
		t.Fatalf("public reopen tip %d %x %v; want %d %x", height, hash, ok, last.Height, last.HeaderHash)
	}
	if pin, ok := state.ContextFingerprint(); !ok || pin != cliPin {
		t.Fatal("reopened state reports a different fingerprint")
	}

	// Different settings select a different pin, so the CLI state refuses them.
	other := opts
	other.Policy.RetainHeaders = 17
	if _, err := spv.LoadTrustedState(statePath, anchor, other); !errors.Is(err, verify.ErrContextFingerprintMismatch) {
		t.Fatalf("changed retention opened the CLI state: %v", err)
	}
}
