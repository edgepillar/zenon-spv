// SPDX-License-Identifier: MIT

package conformance_test

import (
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// An application decides with these fields whether it was paid. So they must be the ones
// of the node, also in their text form. The recorded RPC rows come from the node.
func TestCompiledCLIShowsAcceptedBlocks(t *testing.T) {
	bin := buildQueryCLIs(t, "zenon-spv")["zenon-spv"]
	c, bundle := delayedInclusionBundle(t)
	opts, _ := delayedOptions(t, c)
	dir := t.TempDir()
	common := []string{"--genesis-config", writeCLIJSON(t, dir, "anchor.json", c.Chain.Anchor), "--retain-headers", "16",
		"--protocol-profile", writeCLIJSON(t, dir, "profile.json", opts.Policy.ProtocolProfile), "--state", filepath.Join(dir, "state.json")}
	// The state ends at 5013. So the blocks in 5003 and 5007 are deep enough, and the ones in 5011 are not.
	seed := bundle
	seed.Headers, seed.Commitments, seed.Segments = bundle.Headers[:13], nil, nil
	checkProcessReport(t, runQueryCLI(t, bin, append(append([]string{"verify-headers", "--json"}, common...), writeCLIJSON(t, dir, "seed.json", seed))...), 0, "ACCEPT")
	bundle.Headers = nil
	query := func(options ...string) queryCLIResult {
		t.Helper()
		args := append(append([]string{"verify-segment", "--retained-only"}, common...), options...)
		result := runQueryCLI(t, bin, append(args, writeCLIJSON(t, dir, "proof.json", bundle))...)
		if result.code != 2 || len(result.stderr) != 0 {
			t.Fatalf("%v: exit %d: %s%s", options, result.code, result.stdout, result.stderr)
		}
		return result
	}

	report := losslessObject(t, query("--json", "--show-blocks").stdout)
	rows := report["results"].([]any)
	if len(rows) != 6 {
		t.Fatalf("%d rows, want two segments with three blocks", len(rows))
	}
	var texts []string
	for i, value := range rows {
		row := value.(map[string]any)
		block, momentum := row["block"], row["momentum"]
		delete(row, "block")
		delete(row, "momentum")
		if i%3 == 2 {
			if block != nil || momentum != nil || row["reason"] != "ReasonInsufficientFinality" {
				t.Errorf("row %d shows a block that was not accepted: %v %v %v", i, row["reason"], block, momentum)
			}
			continue
		}
		var node struct {
			Address, ToAddress, TokenStandard, Amount, Hash, FromBlockHash string
			Height, BlockType                                              json.Number
			Data                                                           []byte
		}
		if err := json.Unmarshal(c.Segments[i/3].Vectors[i%3].RPC, &node); err != nil {
			t.Fatal(err)
		}
		dataHash := sha3.Sum256(node.Data)
		header := c.Chain.Vectors[2+4*(i%3)].Header
		if header.Height != 5003 && header.Height != 5007 {
			t.Fatal("unexpected recorded momentum")
		}
		want := map[string]any{"address": node.Address, "height": node.Height, "hash": node.Hash, "block_type": node.BlockType,
			"to_address": node.ToAddress, "token_standard": node.TokenStandard, "amount": node.Amount,
			"from_block_hash": node.FromBlockHash, "data_hash": hex.EncodeToString(dataHash[:])}
		wantMomentum := map[string]any{"hash": hex.EncodeToString(header.HeaderHash[:]),
			"height": json.Number(fmt.Sprint(header.Height)), "timestamp_unix": json.Number(fmt.Sprint(header.TimestampUnix))}
		if !reflect.DeepEqual(block, want) || !reflect.DeepEqual(momentum, wantMomentum) {
			t.Errorf("row %d:\n got %v %v\nwant %v %v", i, block, momentum, want, wantMomentum)
		}
		text := "block:\n"
		for _, name := range []string{"address", "height", "hash", "block_type", "to_address", "token_standard", "amount", "from_block_hash", "data_hash"} {
			text += fmt.Sprintf("  %s: %v\n", name, want[name])
		}
		texts = append(texts, text+fmt.Sprintf("momentum: %d %x %s\n", header.Height, header.HeaderHash,
			time.Unix(int64(header.TimestampUnix), 0).UTC().Format(time.RFC3339)))
	}
	// Nothing else changes, and without the option nothing at all.
	if plain := losslessObject(t, query("--json").stdout); !reflect.DeepEqual(plain, report) {
		t.Errorf("the option changes other parts of the report:\n%v\n%v", report, plain)
	}

	shown := string(query("--show-blocks").stdout)
	blocks := regexp.MustCompile(`(?m)^block:\n(?:  .*\n){9}momentum: .*\n`)
	if got := blocks.FindAllString(shown, -1); !slices.Equal(got, texts) {
		t.Errorf("text report:\n%s\nwant:\n%s", strings.Join(got, ""), strings.Join(texts, ""))
	}
	if plain := string(query().stdout); plain != blocks.ReplaceAllString(shown, "") {
		t.Errorf("the option changes other lines of the text:\n%s", plain)
	}
}
