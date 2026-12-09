// SPDX-License-Identifier: MIT

package bitcoin

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"testing"
)

// mainnetVectors holds public mainnet data. See the file's description and
// docs/bitcoin-header-conformance.md for its provenance.
type mainnetVectors struct {
	Description string            `json:"description"`
	Headers     map[string]string `json:"headers"`
	Block100000 struct {
		Height uint32   `json:"height"`
		Header string   `json:"header"`
		TxIDs  []string `json:"txids"`
		Txs    []string `json:"txs"`
	} `json:"block100000"`
}

func loadVectors(t *testing.T) mainnetVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/mainnet-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v mainnetVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (v mainnetVectors) header(t *testing.T, height uint32) Header {
	t.Helper()
	s, ok := v.Headers[strconv.FormatUint(uint64(height), 10)]
	if !ok {
		t.Fatalf("no fixture header at height %d", height)
	}
	h, err := ParseHeader(decodeHex(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (v mainnetVectors) headers(t *testing.T, from, to uint32) []Header {
	t.Helper()
	var out []Header
	for height := from; height <= to; height++ {
		out = append(out, v.header(t, height))
	}
	return out
}

// checkpoint assembles trusted state from the fixture, as a caller would from
// its own trust configuration.
func (v mainnetVectors) checkpoint(t *testing.T, height, periodStart uint32) Checkpoint {
	t.Helper()
	cp := Checkpoint{Height: height, Header: v.header(t, height), PeriodStartTime: v.header(t, periodStart).Time}
	for h := height - min(height, medianTimeSpan-1); h < height; h++ {
		cp.PriorTimes = append(cp.PriorTimes, v.header(t, h).Time)
	}
	return cp
}

func (v mainnetVectors) block100000(t *testing.T) (Header, [][]byte, []Hash) {
	t.Helper()
	header, err := ParseHeader(decodeHex(t, v.Block100000.Header))
	if err != nil {
		t.Fatal(err)
	}
	var txs [][]byte
	var ids []Hash
	for i, s := range v.Block100000.Txs {
		tx := decodeHex(t, s)
		id := TxID(tx)
		if id.String() != v.Block100000.TxIDs[i] {
			t.Fatalf("transaction %d hashes to %s, fixture lists %s", i, id, v.Block100000.TxIDs[i])
		}
		txs, ids = append(txs, tx), append(ids, id)
	}
	return header, txs, ids
}

// merkleBranch is an independent reference for Bitcoin's Merkle tree, which
// duplicates the last node of every odd-length level.
func merkleBranch(leaves []Hash, index int) (Hash, []Hash) {
	level := slices.Clone(leaves)
	var branch []Hash
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		branch = append(branch, level[index^1])
		next := make([]Hash, len(level)/2)
		for i := range next {
			var pair [64]byte
			copy(pair[:32], level[2*i][:])
			copy(pair[32:], level[2*i+1][:])
			next[i] = DoubleSHA256(pair[:])
		}
		level, index = next, index/2
	}
	return level[0], branch
}
