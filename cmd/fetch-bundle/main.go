// Command fetch-bundle assembles a verifiable HeaderBundle from a
// Zenon RPC node, suitable for piping to `zenon-spv verify-headers`.
//
// Each Momentum returned by the RPC is recomputed locally before being
// included; a peer that lies about a hash surfaces as an error, never
// as a returned bundle. The resulting bundle is byte-equivalent to
// what the verifier expects per ADR 0001.
//
// Default flow: read the frontier, walk back COUNT+1 momentums,
// emit (COUNT) momentums as the bundle and the (COUNT+1)th-back
// momentum as a checkpoint trust root. The bundle's `claimed_genesis`
// is set to the checkpoint hash so verify-headers can be invoked with
// `--genesis-config <checkpoint>` directly.
// --proof-only omits the headers for a later retained-state query. It
// requires commitment or segment targets and cannot export a checkpoint.
// --genesis-config binds claimed_genesis to the caller's selected anchor, so a
// header or proof-only bundle can extend or query a state resumed from that
// anchor. It cannot also export a checkpoint.
// Fetch success never authenticates the caller's local state or a proof.
//
// Single-peer (default):
//
//	fetch-bundle --rpc <url> [--height <n>] [--count <n>]
//	             [--out <bundle.json>] [--checkpoint <out.json>]
//
// Multi-peer cross-check (recommended):
//
//	fetch-bundle --peers <url1>,<url2>,<url3> [--quorum K] ...
//
// Multi-peer mode fans the same query to every peer in parallel and
// returns the result only if at least Quorum peers agree byte-for-byte
// on the recomputed Momentum hash at every height. Disagreement —
// which is the spec's REFUSED-on-isolation signal
// (zenon-spv-vault/spec/spv-implementation-guide.md §9.1) — fails the
// command.
//
// Flags can also be supplied via env:
//
//	ZENON_SPV_RPC    — single-peer URL (used if --rpc and --peers omitted)
//	ZENON_SPV_PEERS  — comma-separated peer URLs (used if --peers omitted)
//
// fetch-bundle version [--json] prints privacy-filtered build identity before
// reading these settings or constructing any RPC client. --version is an alias.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/edgepillar/zenon-spv/internal/buildinfo"
	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/fetch"
	"github.com/edgepillar/zenon-spv/internal/proof"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		os.Exit(buildinfo.Run("fetch-bundle", os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == experimentalCollectionCommand {
		os.Exit(runExperimentalCollection(context.Background(), os.Args[2:], os.Stdout, os.Stderr, fetch.NewClient))
	}
	if len(os.Args) > 1 && os.Args[1] == experimentalContextCollectionCommand {
		os.Exit(runExperimentalCollectionMode(context.Background(), os.Args[2:], os.Stdout, os.Stderr, fetch.NewClient, true))
	}
	if len(os.Args) > 1 && os.Args[1] == experimentalVaultCollectionCommand {
		os.Exit(runExperimentalVaultCollection(context.Background(), os.Args[2:], os.Stdout, os.Stderr, fetch.NewClient))
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "fetch-bundle:", err)
		os.Exit(1)
	}
}

func run(args []string) (failure error) {
	fs := flag.NewFlagSet("fetch-bundle", flag.ContinueOnError)
	// flag syntax errors include untrusted names and values; keep them private.
	fs.SetOutput(io.Discard)
	rpcURL := fs.String("rpc", os.Getenv("ZENON_SPV_RPC"), "single-peer RPC URL (or set ZENON_SPV_RPC)")
	peersFlag := fs.String("peers", os.Getenv("ZENON_SPV_PEERS"), "comma-separated peer URLs for cross-check (or set ZENON_SPV_PEERS)")
	// Environment defaults remain live values but must not appear in usage text.
	fs.Lookup("rpc").DefValue = ""
	fs.Lookup("peers").DefValue = ""
	quorum := fs.Int("quorum", 0, "minimum agreeing peers; 0 = require unanimous (len(peers))")
	heightArg := fs.Int64("height", -1, "last bundle momentum height; -1 = use frontier (with safety margin in multi-peer mode)")
	safetyMargin := fs.Uint64("safety-margin", 6, "in multi-peer frontier mode, drop this many heights below median(frontiers)")
	count := fs.Int("count", 6, "number of momentums to include in the bundle (1..100000)")
	out := fs.String("out", "-", "bundle output path; '-' = stdout")
	checkpointPath := fs.String("checkpoint", "", "if set, write the trust-anchor checkpoint to this path")
	timeout := fs.Duration("timeout", 30*time.Second, "overall fetch timeout (must be positive)")
	commitmentsFlag := fs.String("commitments", "", "comma-separated z1... addresses to attest in the bundle window (also retains parsed Content slices)")
	segmentsFlag := fs.String("segments", "", "comma-separated z1ADDR:HEIGHT or z1ADDR:START-END specs; fetched account blocks become AccountSegments and their addresses are auto-added to commitments")
	proofOnly := fs.Bool("proof-only", false, "emit evidence without headers for a retained-state query; requires targets and forbids --checkpoint")
	var genesisConfig string
	fs.Func("genesis-config", "bind claimed_genesis to an independently selected anchor JSON file; forbids --checkpoint", func(value string) error {
		if genesisConfig != "" || value == "" {
			return errors.New("duplicate or empty genesis config")
		}
		genesisConfig = value
		return nil
	})
	var momentumHeights string
	var heightSelections int
	fs.Func("momentum-heights", "increasing unique confirming heights; requires --proof-only and a positive --height (max 1024)", func(value string) error {
		// Defer validation so flag.Parse cannot echo an invalid private value.
		heightSelections++
		momentumHeights = value
		return nil
	})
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
		return errors.New("fetch-bundle does not accept positional arguments")
	}
	if heightSelections > 1 || heightSelections == 1 && momentumHeights == "" {
		return errors.New("duplicate or empty momentum-height selection")
	}
	if *count < 1 || *count > verify.DefaultMaxHeaders {
		return fmt.Errorf("--count must be between 1 and %d", verify.DefaultMaxHeaders)
	}
	if *heightArg < -1 || *heightArg == 0 {
		return errors.New("--height must be -1 (frontier) or a positive height")
	}
	if *heightArg > 0 && uint64(*heightArg) <= uint64(*count) {
		return errors.New("--height must exceed --count to leave a positive checkpoint height")
	}
	if *timeout <= 0 {
		return errors.New("--timeout must be positive")
	}
	if *proofOnly && *checkpointPath != "" {
		return errors.New("--proof-only cannot export a checkpoint; use the independently trusted anchor and state for verification")
	}
	var selectedAnchor *verify.GenesisTrustRoot
	if genesisConfig != "" {
		// A header bundle may also carry the selected anchor, so a state resumed
		// from that anchor accepts it. A new checkpoint would contradict it.
		if *checkpointPath != "" {
			return errors.New("--genesis-config binds the bundle to an existing anchor and cannot export a --checkpoint")
		}
		selected, err := verify.LoadGenesisFromConfig(genesisConfig)
		if err != nil {
			return errors.New("could not load --genesis-config")
		}
		selectedAnchor = &selected
	}
	requestedCount := uint64(*count) + 1 // Include the checkpoint before the bundle.
	var selectedHeights []uint64
	if heightSelections == 1 {
		if !*proofOnly || *heightArg <= 0 {
			return errors.New("--momentum-heights requires --proof-only and a positive --height")
		}
		end := uint64(*heightArg)
		heights, err := fetch.ParseMomentumHeights(momentumHeights, end-uint64(*count), end)
		if err != nil {
			return err
		}
		selectedHeights = append([]uint64{end - uint64(*count)}, heights...)
		requestedCount = uint64(len(selectedHeights))
	}

	var rpcSet, peersSet bool
	fs.Visit(func(f *flag.Flag) {
		rpcSet = rpcSet || f.Name == "rpc"
		peersSet = peersSet || f.Name == "peers"
	})
	if rpcSet && !peersSet {
		*peersFlag = "" // An explicit RPC selection overrides an environment peer list.
	}
	urls, err := fetch.ParsePeers(*peersFlag)
	if err != nil {
		return err
	}
	if len(urls) == 0 && strings.TrimSpace(*rpcURL) != "" {
		urls = []string{strings.TrimSpace(*rpcURL)}
	}
	if len(urls) == 0 {
		return errors.New("either --rpc <url> or --peers <url1>,<url2>,... required")
	}
	if *quorum < 0 || *quorum > len(urls) {
		return errors.New("--quorum must be 0 (unanimous) or between 1 and the number of peers")
	}
	multi := len(urls) > 1
	*rpcURL = urls[0] // Use the resolved selection consistently in all fetch paths.

	targetAddresses, err := decodeTargetAddresses(*commitmentsFlag)
	if err != nil {
		return err
	}
	segmentSpecs, err := parseSegmentSpecs(*segmentsFlag)
	if err != nil {
		return err
	}
	// Segments imply commitment targets: the verifier needs the
	// AccountHeader of every block in a segment to be committed.
	for _, s := range segmentSpecs {
		if !containsAddress(targetAddresses, s.address) {
			targetAddresses = append(targetAddresses, s.address)
		}
	}
	if *proofOnly && len(targetAddresses) == 0 {
		return errors.New("--proof-only requires at least one --commitments or --segments target")
	}
	outputs, err := resolveOutputDestinations(*out, *checkpointPath)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	// A failed request cannot tell which limit ended it, so name the option here.
	defer func() {
		if ctx.Err() != nil && errors.Is(failure, context.DeadlineExceeded) {
			failure = fmt.Errorf("%w\n--timeout %s ended this fetch; a longer one gives the peers more time", failure, *timeout)
		}
	}()

	var detailed []fetch.DetailedHeader
	var selectedTarget *chain.Header
	var sourceLabel string
	// Segments reuse this client, and with it the open peer connections.
	var segmentSource accountBlockFetcher
	if multi {
		mc := fetch.NewMultiClient(urls)
		if *quorum > 0 {
			mc.Quorum = *quorum
		}
		mc.LimitRequests(*timeout)
		segmentSource = mc
		if selectedHeights != nil {
			detailed, err = mc.FetchSelectedDetailed(ctx, selectedHeights)
			if err != nil {
				return fmt.Errorf("multi-fetch selected momentums: %w", err)
			}
		} else {
			target, err := resolveEndHeaderMulti(ctx, mc, *heightArg, *safetyMargin)
			if err != nil {
				return err
			}
			selectedTarget = &target
			end := target.Height
			if end <= uint64(*count) {
				return fmt.Errorf("end height %d too low for --count=%d and a positive checkpoint", end, *count)
			}
			start := end - uint64(*count)
			detailed, err = mc.FetchByHeightDetailed(ctx, start, requestedCount)
			if err != nil {
				return fmt.Errorf("multi-fetch [%d..%d]: %w", start, end, err)
			}
		}
		sourceLabel = fmt.Sprintf("multi-peer (n=%d, quorum=%d)", len(urls), mc.Quorum)
	} else {
		client := fetch.NewClient(*rpcURL)
		client.HTTP.Timeout = *timeout
		segmentSource = client
		if selectedHeights != nil {
			detailed, err = client.FetchSelectedDetailed(ctx, selectedHeights)
			if err != nil {
				return fmt.Errorf("fetch selected momentums: %w", err)
			}
		} else {
			end, observedTarget, err := resolveEndHeight(ctx, client, *heightArg)
			if err != nil {
				return err
			}
			selectedTarget = observedTarget
			if end <= uint64(*count) {
				return fmt.Errorf("end height %d too low for --count=%d and a positive checkpoint", end, *count)
			}
			start := end - uint64(*count)
			detailed, err = client.FetchByHeightDetailed(ctx, start, requestedCount)
			if err != nil {
				return fmt.Errorf("fetch [%d..%d]: %w", start, end, err)
			}
		}
		sourceLabel = "single-peer"
	}

	if uint64(len(detailed)) != requestedCount {
		return fmt.Errorf("internal: got %d detailed momentums, expected %d", len(detailed), requestedCount)
	}
	if selectedTarget != nil {
		last := detailed[len(detailed)-1].Header
		if last.Height != selectedTarget.Height || last.HeaderHash != selectedTarget.HeaderHash ||
			!bytes.Equal(last.PublicKey, selectedTarget.PublicKey) || !bytes.Equal(last.Signature, selectedTarget.Signature) {
			return errors.New("fetched range differs from the selected target")
		}
	}
	anchor := detailed[0].Header
	claimedGenesis := anchor.HeaderHash
	if selectedAnchor != nil {
		if selectedAnchor.ChainID != anchor.ChainIdentifier {
			return errors.New("--genesis-config chain ID differs from the fetched chain")
		}
		// A state rooted at the anchor retains only later headers, and its first
		// extension must link to the anchor or a later tip.
		if *proofOnly && detailed[len(detailed)-1].Header.Height <= selectedAnchor.Height {
			return errors.New("--genesis-config anchor is not below the fetched range end, so its state cannot use these proofs")
		}
		if !*proofOnly && anchor.Height < selectedAnchor.Height {
			return errors.New("--genesis-config anchor is above the fetched window start, so its state cannot accept these headers")
		}
		for _, momentum := range detailed {
			if momentum.Header.Height == selectedAnchor.Height && momentum.Header.HeaderHash != selectedAnchor.HeaderHash {
				return errors.New("fetched momentum disagrees with --genesis-config at the selected anchor height")
			}
		}
		claimedGenesis = selectedAnchor.HeaderHash
	}
	bundleDetailed := detailed[1:]
	bundleHeaders := []chain.Header{}
	if !*proofOnly {
		bundleHeaders = make([]chain.Header, len(bundleDetailed))
		for i, d := range bundleDetailed {
			bundleHeaders[i] = d.Header
		}
	}

	// These are the verifier's default limits. It would refuse a larger bundle.
	const lessEvidence = "choose a smaller --count or request fewer proofs"
	commitments, err := buildCommitments(bundleDetailed, targetAddresses)
	if err != nil {
		return fmt.Errorf("build commitments: %w; %s", err, lessEvidence)
	}

	bundle := proof.HeaderBundle{
		Version:        proof.WireVersion,
		ChainID:        anchor.ChainIdentifier,
		ClaimedGenesis: claimedGenesis,
		Headers:        bundleHeaders,
		Commitments:    commitments,
	}
	committed := make(map[chain.AccountHeader]bool, len(commitments))
	for _, c := range commitments {
		committed[c.Target] = true
	}
	var totalBlocks, unconfirmed int
	encoded, err := encodeBundleWithSegments(bundle, verify.DefaultMaxBundleBytes, len(segmentSpecs), func(i int) (proof.AccountSegment, error) {
		segment, err := fetchSegment(ctx, segmentSource, segmentSpecs[i])
		if err != nil {
			return proof.AccountSegment{}, fmt.Errorf("fetch segment %d: %w", i+1, err)
		}
		totalBlocks += len(segment.Blocks)
		for i := range segment.Blocks {
			if !committed[segment.Blocks[i].AccountHeader()] {
				unconfirmed++
			}
		}
		return segment, nil
	})
	if errors.Is(err, proof.ErrBundleTooLarge) {
		err = fmt.Errorf("%w of %d bytes; %s", err, verify.DefaultMaxBundleBytes, lessEvidence)
	}
	if err != nil {
		return fmt.Errorf("encode bundle: %w", err)
	}
	outputData := [][]byte{encoded}

	if *checkpointPath != "" {
		ck := struct {
			ChainID    uint64     `json:"chain_id"`
			Height     uint64     `json:"height"`
			HeaderHash chain.Hash `json:"header_hash"`
		}{
			ChainID:    anchor.ChainIdentifier,
			Height:     anchor.Height,
			HeaderHash: anchor.HeaderHash,
		}
		checkpointJSON, err := json.Marshal(ck)
		if err != nil {
			return fmt.Errorf("encode checkpoint: %w", err)
		}
		outputData = append(outputData, append(checkpointJSON, '\n'))
	}
	if err := publishOutputs(outputs, outputData, os.Stdout, defaultOutputIO()); err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "OK: source=%s\n", sourceLabel)
	if multi {
		fmt.Fprintf(os.Stderr, "source_trust:\n")
		fmt.Fprintf(os.Stderr, "  - %s\n", verify.TrustRPCQuorum)
	}
	if *proofOnly {
		if selectedHeights != nil {
			fmt.Fprintf(os.Stderr, "OK: proof-only evidence from %d selected momentum heights; no headers or checkpoint exported\n", len(bundleDetailed))
		} else {
			fmt.Fprintf(os.Stderr, "OK: proof-only evidence from heights=[%d..%d]; no headers or checkpoint exported\n",
				bundleDetailed[0].Header.Height, bundleDetailed[len(bundleDetailed)-1].Header.Height)
		}
		fmt.Fprintln(os.Stderr, "Verification required: run a proof command with --retained-only, the existing trusted state, and anchor")
	} else {
		if selectedAnchor != nil {
			// The observed window start is not a new trust root here.
			fmt.Fprintf(os.Stderr, "OK: claimed_genesis is the selected anchor height=%d; window starts after height=%d\n",
				selectedAnchor.Height, anchor.Height)
		} else {
			fmt.Fprintf(os.Stderr, "OK: anchor height=%d hash=%s\n", anchor.Height, hex.EncodeToString(anchor.HeaderHash[:]))
		}
		fmt.Fprintf(os.Stderr, "OK: bundle heights=[%d..%d] count=%d\n",
			bundleHeaders[0].Height, bundleHeaders[len(bundleHeaders)-1].Height, len(bundleHeaders))
	}
	if len(commitments) > 0 || len(targetAddresses) > 0 {
		fmt.Fprintf(os.Stderr, "OK: commitments=%d (targets=%d)\n", len(commitments), len(targetAddresses))
	}
	if len(segmentSpecs) > 0 {
		fmt.Fprintf(os.Stderr, "OK: segments=%d (blocks=%d)\n", len(segmentSpecs), totalBlocks)
	}
	if unconfirmed > 0 {
		fmt.Fprintf(os.Stderr, "NOTE: %d of %d blocks not confirmed by the momentums of this bundle; the verifier refuses them with ReasonMissingProof\n",
			unconfirmed, totalBlocks)
	}
	return nil
}

// segmentSpec captures a parsed --segments entry.
type segmentSpec struct {
	addressBech32 string
	address       chain.Address
	startHeight   uint64
	count         uint64
}

func parseSegmentSpecs(s string) ([]segmentSpec, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	out := make([]segmentSpec, 0, len(parts))
	var totalBlocks uint64
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, fmt.Errorf("--segments: entry %d of %d is empty", i+1, len(parts))
		}
		colon := strings.Index(p, ":")
		if colon < 0 {
			return nil, fmt.Errorf("--segments: missing ':' in %q (want ADDR:HEIGHT or ADDR:START-END)", p)
		}
		addrStr := p[:colon]
		rangeStr := p[colon+1:]
		raw, err := fetch.DecodeZenonAddress(addrStr)
		if err != nil {
			return nil, fmt.Errorf("--segments: address %q: %w", addrStr, err)
		}
		var start, count uint64
		if dash := strings.Index(rangeStr, "-"); dash >= 0 {
			s1, err := strconv.ParseUint(strings.TrimSpace(rangeStr[:dash]), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("--segments: start in %q: %w", p, err)
			}
			s2, err := strconv.ParseUint(strings.TrimSpace(rangeStr[dash+1:]), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("--segments: end in %q: %w", p, err)
			}
			if s1 == 0 {
				return nil, errors.New("--segments: start height must be positive")
			}
			if s2 < s1 {
				return nil, fmt.Errorf("--segments: end %d < start %d in %q", s2, s1, p)
			}
			start = s1
			count = s2 - s1 + 1
		} else {
			h, err := strconv.ParseUint(strings.TrimSpace(rangeStr), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("--segments: height in %q: %w", p, err)
			}
			start = h
			count = 1
		}
		if start == 0 {
			return nil, errors.New("--segments: start height must be positive")
		}
		if count > uint64(verify.DefaultMaxSegmentBlocks) {
			return nil, fmt.Errorf("--segments: each range is limited to %d blocks", verify.DefaultMaxSegmentBlocks)
		}
		if len(out) >= verify.DefaultMaxSegments || count > uint64(verify.DefaultMaxTotalSegmentBlocks)-totalBlocks {
			return nil, errors.New("--segments: segment count or aggregate block limit exceeded")
		}
		totalBlocks += count
		out = append(out, segmentSpec{
			addressBech32: addrStr,
			address:       chain.Address(raw),
			startHeight:   start,
			count:         count,
		})
	}
	return out, nil
}

func containsAddress(set []chain.Address, a chain.Address) bool {
	for _, x := range set {
		if x == a {
			return true
		}
	}
	return false
}

type accountBlockFetcher interface {
	FetchAccountBlocksByHeight(ctx context.Context, address string, start, count uint64) ([]chain.AccountBlock, error)
}

func fetchSegment(ctx context.Context, source accountBlockFetcher, spec segmentSpec) (proof.AccountSegment, error) {
	blocks, err := source.FetchAccountBlocksByHeight(ctx, spec.addressBech32, spec.startHeight, spec.count)
	if err != nil {
		return proof.AccountSegment{}, fmt.Errorf("address %s: %w", spec.addressBech32, err)
	}
	return proof.AccountSegment{Address: spec.address, Blocks: blocks}, nil
}

// decodeTargetAddresses parses --commitments flag input. Empty input
// is allowed and disables commitment emission entirely. An empty entry in a
// list is an error, because the bundle would lack evidence without a word.
func decodeTargetAddresses(s string) ([]chain.Address, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	out := make([]chain.Address, 0, len(parts))
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, fmt.Errorf("--commitments: entry %d of %d is empty", i+1, len(parts))
		}
		raw, err := fetch.DecodeZenonAddress(p)
		if err != nil {
			return nil, fmt.Errorf("address %q: %w", p, err)
		}
		out = append(out, chain.Address(raw))
	}
	return out, nil
}

// buildCommitments emits a CommitmentEvidence for every (target, momentum)
// pair where the target address has at least one AccountHeader in the
// momentum's content. The full sorted Content slice is attached as
// FlatContentEvidence — bandwidth O(m), per the spec-vs-impl Merkle
// gap documented in zenon-spv-vault/notes/account-block-merkle-paths.md.
func buildCommitments(details []fetch.DetailedHeader, targets []chain.Address) ([]proof.CommitmentEvidence, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	targetSet := make(map[chain.Address]struct{}, len(targets))
	for _, a := range targets {
		targetSet[a] = struct{}{}
	}
	var out []proof.CommitmentEvidence
	var totalMembers int
	for _, d := range details {
		if len(d.Content) == 0 {
			continue
		}
		// Find every AccountHeader whose Address matches a target.
		// One CommitmentEvidence per match; FlatContentEvidence is
		// shared content but the Target differs per emitted evidence.
		var matches int
		for _, ah := range d.Content {
			if _, ok := targetSet[ah.Address]; ok {
				matches++
			}
		}
		if matches == 0 {
			continue
		}
		if matches > verify.DefaultMaxCommitments-len(out) {
			return nil, errors.New("commitment count exceeds default verifier limit")
		}
		if len(d.Content) > verify.DefaultMaxFlatEvidenceMembers {
			return nil, errors.New("flat evidence size exceeds default verifier limit")
		}
		// Count serialized repetitions, even though the in-memory slice is shared.
		// Divide before multiplying so an adversarial shape cannot overflow.
		if matches > (verify.DefaultMaxTotalFlatEvidenceMembers-totalMembers)/len(d.Content) {
			return nil, errors.New("aggregate flat evidence size exceeds default verifier limit")
		}
		totalMembers += matches * len(d.Content)
		sortedCopy := append([]chain.AccountHeader{}, d.Content...)
		flat := &proof.FlatContentEvidence{SortedHeaders: sortedCopy}
		for _, m := range d.Content {
			if _, ok := targetSet[m.Address]; !ok {
				continue
			}
			out = append(out, proof.CommitmentEvidence{
				Height: d.Header.Height,
				Target: m,
				Flat:   flat,
			})
		}
	}
	return out, nil
}

func resolveEndHeaderMulti(ctx context.Context, mc *fetch.MultiClient, requested int64, safety uint64) (chain.Header, error) {
	if requested >= 0 {
		// Caller pinned a height; just verify all peers agree at it.
		headers, err := mc.FetchByHeight(ctx, uint64(requested), 1)
		if err != nil {
			return chain.Header{}, err
		}
		return headers[0], nil
	}
	return mc.FetchFrontierAtAgreedHeight(ctx, safety)
}

// An explicit single-peer height has no earlier observed envelope to compare.
func resolveEndHeight(ctx context.Context, c *fetch.Client, requested int64) (uint64, *chain.Header, error) {
	if requested >= 0 {
		return uint64(requested), nil, nil
	}
	frontier, err := c.FetchFrontier(ctx)
	if err != nil {
		return 0, nil, fmt.Errorf("frontier: %w", err)
	}
	return frontier.Height, &frontier, nil
}
