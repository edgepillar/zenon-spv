// Command derive-producer-schedule walks an inclusive height range
// against operator-selected peers, records each momentum's
// (height, timestampUnix, producing-address) triple, and emits an
// operator-attested JSON ProducerSchedule with a content hash.
// Peer agreement and this hash are not attestation signatures.
//
// Usage:
//
//	derive-producer-schedule \
//	    --peers <url1>,<url2>,<url3> \
//	    --from <height> --through <height> \
//	    --chain-id <id> \
//	    --out <schedule.json>
//
// The tool is a release-time maintainer utility. The schedule it
// emits is consumed by `zenon-spv verify-* --schedule <path>` and
// `zenon-spv watch --schedule <path>` (Branch 5b). See
// docs/producer-set-verification.md for the full design and the
// trust assumptions that survive the schedule (the schedule is an
// operator attestation, not a consensus proof).
//
// MultiClient is used for fetching, so k-of-n peer agreement is
// already enforced inside the call — any disagreement at any height
// aborts the run rather than emitting a partial schedule.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/fetch"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "derive-producer-schedule:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("derive-producer-schedule", flag.ContinueOnError)
	// flag syntax errors include untrusted names and values; keep them private.
	fs.SetOutput(io.Discard)
	peersFlag := fs.String("peers", os.Getenv("ZENON_SPV_PEERS"), "comma-separated peer URLs (or set ZENON_SPV_PEERS); at least 3 recommended")
	fs.Lookup("peers").DefValue = "" // Help must not print environment credentials.
	from := fs.Uint64("from", 0, "inclusive start height (at least 2; genesis has no elected signer)")
	through := fs.Uint64("through", 0, "inclusive end height")
	chainID := fs.Uint64("chain-id", 1, "expected chain id of all observations (default mainnet=1)")
	outPath := fs.String("out", "", "path to write the schedule JSON (required)")
	batchSize := fs.Uint64("batch-size", 100, "momentums fetched per batch")
	quorum := fs.Int("quorum", 0, "minimum agreeing peers, at least 2 (0 = require unanimous over all --peers)")
	timeout := fs.Duration("timeout", 5*time.Minute, "overall RPC timeout for the run")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(os.Stderr)
			fs.Usage()
			return err
		}
		return errors.New("invalid command syntax")
	}
	fs.SetOutput(os.Stderr)
	if fs.NArg() != 0 {
		return errors.New("positional arguments are not supported")
	}

	urls := splitPeers(*peersFlag)
	if len(urls) < 2 {
		return errors.New("at least two --peers required (single-peer = no cross-check)")
	}
	if len(urls) < 3 {
		fmt.Fprintln(os.Stderr, "WARNING: fewer than 3 peers — design recommends N >= 3 for meaningful attestation")
	}
	if *from == 0 || *through == 0 {
		return errors.New("--from and --through are both required (inclusive)")
	}
	if *from > *through {
		return fmt.Errorf("--from=%d > --through=%d", *from, *through)
	}
	if *outPath == "" {
		return errors.New("--out is required")
	}
	destination, err := resolveScheduleOutput(*outPath)
	if err != nil {
		return err
	}
	if *batchSize == 0 {
		*batchSize = 100
	}

	multi := fetch.NewMultiClient(urls)
	if *quorum != 0 {
		multi.Quorum = *quorum
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	schedule, err := deriveSchedule(ctx, multi, *chainID, *from, *through, *batchSize, os.Stderr)
	if err != nil {
		// A failed request cannot tell which limit ended it, so name the option here.
		if ctx.Err() != nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, fetch.ErrNotEnoughPeers)) {
			err = fmt.Errorf("%w\n--timeout %s ended this run; a long range needs a longer one", err, *timeout)
		}
		return err
	}

	buf, err := json.MarshalIndent(schedule, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal schedule: %w", err)
	}
	if err := publishScheduleOutput(destination, buf, defaultScheduleOutputIO()); err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "wrote schedule: %d entries, schedule_hash=%x\n",
		len(schedule.Entries), schedule.ScheduleHash)
	return nil
}

// deriveSchedule is the testable core: fetch every momentum in
// [from, through] inclusive via the multi-peer client, record
// (height, timestampUnix, producing-address) per entry, and
// assemble a validated ProducerSchedule. The observed range must belong
// to the configured chain, have valid signatures, and link across batches.
// This does not authenticate an anchor, activation rules, or elected producers.
//
// progress accepts a non-nil io.Writer for periodic status; tests
// pass io.Discard.
func deriveSchedule(
	ctx context.Context,
	multi *fetch.MultiClient,
	chainID, from, through, batchSize uint64,
	progress writer,
) (*verify.ProducerSchedule, error) {
	if err := validateDerivationInputs(multi, from, through); err != nil {
		return nil, err
	}
	if batchSize == 0 {
		batchSize = 100
	}
	total := through - from + 1
	quorum := multi.Quorum
	if quorum == 0 {
		quorum = len(multi.Peers)
	}
	_, _ = fmt.Fprintf(progress, "deriving schedule: heights %d..%d (%d momentums) across %d peers (quorum=%d)\n",
		from, through, total, len(multi.Peers), quorum)

	// Record the actual per-peer frontier at derivation time as
	// provenance metadata. Each peer's frontier must be at or above
	// `through` — a peer that hasn't seen the requested range cannot
	// attest to it. Without this check we would silently emit a
	// schedule whose SourceHeights metadata was a fiction.
	startTime := time.Now()
	sourcePeers := recordedPeers(multi.Peers)
	sourceHeights := make(map[string]uint64, len(multi.Peers))
	frontiers := make([]chain.Header, len(multi.Peers))
	for i, p := range multi.Peers {
		f, err := p.FetchFrontier(ctx)
		if err != nil {
			return nil, fmt.Errorf("%s: frontier fetch: %w", fetch.PeerLabel(i), err)
		}
		if f.Height < through {
			return nil, fmt.Errorf("%s: frontier=%d below requested --through=%d (peer has not seen the range)",
				fetch.PeerLabel(i), f.Height, through)
		}
		if err := validateObservedHeader(f, chainID); err != nil {
			return nil, fmt.Errorf("%s: frontier: %w", fetch.PeerLabel(i), err)
		}
		sourceHeights[sourcePeers[i]] = f.Height
		frontiers[i] = f
	}

	entries := make([]verify.ProducerEntry, 0, total)
	var previous chain.Header

	for batchStart := from; ; {
		remaining := through - batchStart + 1
		count := min(batchSize, remaining)
		headers, err := multi.FetchByHeight(ctx, batchStart, count)
		if err != nil {
			return nil, fmt.Errorf("fetch batch starting at %d (count=%d): %w", batchStart, count, err)
		}
		if uint64(len(headers)) != count {
			return nil, fmt.Errorf("fetch batch at %d: expected %d headers, got %d", batchStart, count, len(headers))
		}
		for i, h := range headers {
			expectedHeight := batchStart + uint64(i)
			if h.Height != expectedHeight {
				return nil, fmt.Errorf("fetch batch at %d: expected height %d at offset %d, got %d",
					batchStart, expectedHeight, i, h.Height)
			}
			if err := validateObservedHeader(h, chainID); err != nil {
				return nil, err
			}
			if len(entries) > 0 && h.PreviousHash != previous.HeaderHash {
				return nil, fmt.Errorf("height %d: broken linkage in observed range", h.Height)
			}
			entries = append(entries, verify.ProducerEntry{
				Height:        h.Height,
				TimestampUnix: h.TimestampUnix,
				ProducingAddr: chain.PubKeyToAddress(h.PublicKey),
			})
			previous = h
		}
		if total/batchSize >= 10 {
			done := uint64(len(entries))
			_, _ = fmt.Fprintf(progress, "  progress: %d/%d (%.1f%%) elapsed=%s\n",
				done, total, 100*float64(done)/float64(total), time.Since(startTime).Round(time.Second))
		}
		if count == remaining {
			break // Do not increment the terminal height, which may be MaxUint64.
		}
		batchStart += count
	}
	// A frontier inside the requested range must match the later range read.
	// Higher frontiers are observations only; their intervening links were not fetched.
	for i, f := range frontiers {
		if f.Height == through && (f.HeaderHash != previous.HeaderHash ||
			!bytes.Equal(f.PublicKey, previous.PublicKey) || !bytes.Equal(f.Signature, previous.Signature)) {
			return nil, fmt.Errorf("%s: frontier differs from observed range at height %d", fetch.PeerLabel(i), through)
		}
	}

	coverage := []verify.ProducerCoverage{{FromHeight: from, ThroughHeight: through}}
	schedule, err := verify.NewProducerSchedule(chainID, coverage, entries, sourcePeers, sourceHeights)
	if err != nil {
		return nil, fmt.Errorf("build schedule: %w", err)
	}
	return schedule, nil
}

// recordedPeers names the queried peers in the exported schedule. User
// information, path, query and fragment can carry credentials, which do not
// belong in a file that others review, so only the scheme and host are kept.
// Peers that then look alike also get their position in the peer list.
func recordedPeers(peers []*fetch.Client) []string {
	names := make([]string, len(peers))
	for i, p := range peers {
		names[i] = fetch.PeerLabel(i)
		if u, err := url.Parse(p.URL); err == nil && u.Host != "" {
			names[i] = (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
		}
		if slices.Contains(names[:i], names[i]) {
			names[i] += " (" + fetch.PeerLabel(i) + ")"
		}
	}
	return names
}

// Validate before RPC or allocation, including the per-peer frontier requests
// that precede MultiClient fetches. Spellings that net/http requests
// identically are refused as one endpoint. Distinct endpoints still cannot
// establish independent operators; aliases may reach the same node.
func validateDerivationInputs(multi *fetch.MultiClient, from, through uint64) error {
	if from < 2 || through < from {
		return errors.New("schedule range must start after genesis and end at or above its start")
	}
	if through-from >= verify.MaxProducerScheduleEntries {
		return fmt.Errorf("%w: requested range exceeds %d entries", verify.ErrProducerScheduleTooLarge, verify.MaxProducerScheduleEntries)
	}
	if multi == nil || len(multi.Peers) < 2 {
		return errors.New("at least two distinct peers required")
	}
	q := multi.Quorum
	if q == 0 {
		q = len(multi.Peers)
	}
	if q < 2 || q > len(multi.Peers) {
		return errors.New("quorum must be between two and the number of peers")
	}
	seen := make(map[string]bool, len(multi.Peers))
	for _, p := range multi.Peers {
		if p == nil || strings.TrimSpace(p.URL) == "" {
			return errors.New("peer endpoint is empty")
		}
		if seen[strings.TrimSpace(p.URL)] {
			return errors.New("duplicate peer endpoint")
		}
		seen[strings.TrimSpace(p.URL)] = true
	}
	return multi.Validate()
}

func validateObservedHeader(h chain.Header, chainID uint64) error {
	if h.ChainIdentifier != chainID {
		return fmt.Errorf("height %d: chain ID %d differs from configured %d", h.Height, h.ChainIdentifier, chainID)
	}
	if err := chain.ValidateHeaderVersion(h.Version); err != nil {
		return fmt.Errorf("height %d: %w", h.Height, err)
	}
	if h.ComputeHash() != h.HeaderHash {
		return fmt.Errorf("height %d: header hash mismatch (recomputed != claimed)", h.Height)
	}
	if len(h.PublicKey) != ed25519.PublicKeySize || !ed25519.Verify(h.PublicKey, h.HeaderHash[:], h.Signature) {
		return fmt.Errorf("height %d: invalid header signature", h.Height)
	}
	return nil
}

// writer is a narrow io.Writer alias so the file compiles without
// importing "io" at top level (it would be unused if main were
// trimmed further).
type writer interface{ Write(p []byte) (int, error) }

func splitPeers(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := parts[:0]
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
