// SPDX-License-Identifier: MIT

// The example verifies a separately selected header archive through the public Go API.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/edgepillar/zenon-spv"
)

const (
	batchSize    = 1024
	maxHeaders   = 100_000
	maxArchive   = 64 << 20
	maxHeader    = 4096
	maxInputStep = 2 * maxHeader
)

type identity struct {
	Height uint64 `json:"height"`
	Hash   string `json:"hash"`
}

type selection struct {
	ChainID       uint64   `json:"chain_id"`
	Anchor        identity `json:"anchor"`
	Tip           identity `json:"tip"`
	Context       string   `json:"context"`
	ArchiveBytes  int64    `json:"archive_bytes"`
	ArchiveSHA256 string   `json:"archive_sha256"`
}

func decodeHash(s string) ([32]byte, error) {
	var digest [32]byte
	if len(s) != hex.EncodedLen(len(digest)) {
		return digest, errors.New("expected a 32-byte hexadecimal digest")
	}
	_, err := hex.Decode(digest[:], []byte(s))
	return digest, err
}

// readArchive keeps a batch and a small decoder read window in memory. A
// successful read returns a fully checked handle. Earlier batches are local
// to this function, even when a later row or the final digest fails.
func readArchive(input io.Reader, selected selection, profile []byte, headersPerBatch int) (spv.VerifiedState, error) {
	var empty spv.VerifiedState
	if selected.Anchor.Height == 0 || selected.Tip.Height <= selected.Anchor.Height ||
		selected.Tip.Height-selected.Anchor.Height > maxHeaders ||
		selected.ArchiveBytes <= 0 || selected.ArchiveBytes > maxArchive {
		return empty, errors.New("invalid archive size or selected height range")
	}
	anchor, err := decodeHash(selected.Anchor.Hash)
	if err != nil {
		return empty, fmt.Errorf("anchor: %w", err)
	}
	tip, err := decodeHash(selected.Tip.Hash)
	if err != nil {
		return empty, fmt.Errorf("tip: %w", err)
	}
	context, err := decodeHash(selected.Context)
	if err != nil {
		return empty, fmt.Errorf("context: %w", err)
	}
	expectedDigest, err := decodeHash(selected.ArchiveSHA256)
	if err != nil {
		return empty, fmt.Errorf("archive digest: %w", err)
	}
	state, err := spv.NewVerifiedState(
		spv.GenesisTrustRoot{ChainID: selected.ChainID, Height: selected.Anchor.Height, HeaderHash: anchor},
		spv.VerifyOptions{Policy: spv.Policy{W: 6, RetainHeaders: 32}, ProtocolProfileJSON: profile, ExpectedContext: &context},
	)
	if err != nil {
		return empty, err
	}

	// The outer limit probes for one extra byte. Resetting the inner window
	// bounds fresh reads for each parser step, including leading whitespace.
	// The decoder can also use its existing small lookahead.
	total := &io.LimitedReader{R: input, N: selected.ArchiveBytes + 1}
	digest := sha256.New()
	window := &io.LimitedReader{R: io.TeeReader(total, digest), N: maxInputStep}
	decoder := json.NewDecoder(window)
	decoder.UseNumber()
	expectToken := func(want json.Token) error {
		window.N = maxInputStep
		got, err := decoder.Token()
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("expected archive token %v", want)
		}
		return nil
	}
	for _, token := range []json.Token{
		json.Delim('{'), "version", json.Number("1"),
		"chain_id", json.Number(fmt.Sprint(selected.ChainID)),
		"claimed_genesis", hex.EncodeToString(anchor[:]), "headers", json.Delim('['),
	} {
		if err := expectToken(token); err != nil {
			return empty, err
		}
	}

	prefix := fmt.Sprintf(`{"version":1,"chain_id":%d,"claimed_genesis":"%x","headers":[`, selected.ChainID, anchor)
	var batch bytes.Buffer
	batch.WriteString(prefix)
	count, pending := uint64(0), 0
	extend := func() error {
		batch.WriteString("]}")
		result, next, err := state.Extend(spv.HeaderBundle(batch.Bytes()))
		if err != nil {
			return err
		}
		if result.Outcome != spv.OutcomeAccept {
			return fmt.Errorf("headers through record %d: %s %s", count, result.Outcome, result.Reason)
		}
		state = next
		batch.Reset()
		batch.WriteString(prefix)
		pending = 0
		return nil
	}
	expectedCount := selected.Tip.Height - selected.Anchor.Height
	var row json.RawMessage
	for {
		window.N = maxInputStep
		if !decoder.More() {
			// Consume the terminator under the same read budget as More.
			token, err := decoder.Token()
			if err != nil {
				return empty, err
			}
			if token != json.Delim(']') {
				return empty, errors.New("expected the end of the header array")
			}
			break
		}
		if count == expectedCount {
			return empty, errors.New("archive has too many headers")
		}
		if err := decoder.Decode(&row); err != nil {
			return empty, err
		}
		if len(row) > maxHeader {
			return empty, errors.New("archive header exceeds the example's row limit")
		}
		if pending != 0 {
			batch.WriteByte(',')
		}
		batch.Write(row)
		pending++
		count++
		if pending == headersPerBatch {
			if err := extend(); err != nil {
				return empty, err
			}
		}
	}
	if err := expectToken(json.Delim('}')); err != nil {
		return empty, err
	}
	window.N = maxInputStep
	if _, err := decoder.Token(); err != io.EOF || window.N == 0 {
		return empty, errors.New("archive requires a complete EOF with no trailing data")
	}
	if count != expectedCount || total.N != 1 || !bytes.Equal(digest.Sum(nil), expectedDigest[:]) {
		return empty, errors.New("archive count, size or SHA-256 differs from the selection")
	}
	if pending != 0 {
		if err := extend(); err != nil {
			return empty, err
		}
	}
	height, hash, ok := state.Tip()
	if !ok || height != selected.Tip.Height || hash != tip {
		return empty, errors.New("verified tip differs from the selected tip")
	}
	return state, nil
}

func openRegular(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("select a regular input file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		_ = file.Close()
		return nil, errors.New("selected input changed while opening")
	}
	return file, nil
}

func readSmall(path string, limit int64) ([]byte, error) {
	file, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err := errors.Join(err, file.Close()); err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("input exceeds %d bytes", limit)
	}
	return raw, nil
}

func run(args []string) error {
	if len(args) != 4 {
		return errors.New("usage: verify-header-archive selection.json profile.json archive.json checkpoint.json")
	}
	raw, err := readSmall(args[0], 4<<10)
	if err != nil {
		return err
	}
	var selected selection
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&selected); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("selection must contain one JSON object")
	}
	profile, err := readSmall(args[1], 16<<10)
	if err != nil {
		return err
	}
	if len(profile) == 0 {
		return errors.New("select an explicit protocol profile")
	}
	archive, err := openRegular(args[2])
	if err != nil {
		return err
	}
	state, err := readArchive(archive, selected, profile, batchSize)
	if err := errors.Join(err, archive.Close()); err != nil {
		return err
	}
	if _, err := os.Lstat(args[3]); !errors.Is(err, fs.ErrNotExist) {
		return errors.New("select a new checkpoint path in an owned directory")
	}
	return state.Save(args[3])
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "verify-header-archive:", err)
		os.Exit(1)
	}
}
