package chain

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestHeader_ComputeHash_Determinism(t *testing.T) {
	h := Header{
		Version:         1,
		ChainIdentifier: 1,
		PreviousHash:    Hash{0xde, 0xad, 0xbe, 0xef},
		Height:          42,
		TimestampUnix:   1700000000,
		DataHash:        Hash{0x01},
		ContentHash:     Hash{0x02},
		ChangesHash:     Hash{0x03},
	}
	first := h.ComputeHash()
	second := h.ComputeHash()
	if first != second {
		t.Fatalf("ComputeHash not deterministic: %x vs %x", first, second)
	}
	if first.IsZero() {
		t.Fatal("ComputeHash returned zero hash")
	}
}

func TestHeader_ComputeHash_FieldsMatter(t *testing.T) {
	base := Header{
		Version:         1,
		ChainIdentifier: 1,
		Height:          1,
		TimestampUnix:   1,
	}
	baseHash := base.ComputeHash()

	cases := []struct {
		name   string
		mutate func(h *Header)
	}{
		{"version", func(h *Header) { h.Version++ }},
		{"chain_id", func(h *Header) { h.ChainIdentifier++ }},
		{"previous_hash", func(h *Header) { h.PreviousHash[0]++ }},
		{"height", func(h *Header) { h.Height++ }},
		{"timestamp", func(h *Header) { h.TimestampUnix++ }},
		{"data_hash", func(h *Header) { h.DataHash[0]++ }},
		{"content_hash", func(h *Header) { h.ContentHash[0]++ }},
		{"changes_hash", func(h *Header) { h.ChangesHash[0]++ }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := base
			tc.mutate(&h)
			got := h.ComputeHash()
			if got == baseHash {
				t.Fatalf("mutating %s did not change hash", tc.name)
			}
		})
	}
}

func TestHeader_ComputeHash_UnsignedFieldsIgnored(t *testing.T) {
	base := Header{Version: 1, Height: 1}
	baseHash := base.ComputeHash()

	withKey := base
	withKey.PublicKey = []byte{1, 2, 3, 4}
	withKey.Signature = []byte{5, 6, 7, 8}
	withKey.HeaderHash = Hash{0xff} // also unsigned (it's the *output*)

	if withKey.ComputeHash() != baseHash {
		t.Fatal("ComputeHash changed when only unsigned fields differed")
	}
}

func TestHash_TextRoundTrip(t *testing.T) {
	original := Hash{0x12, 0x34, 0x56, 0x78}
	for i := 4; i < HashSize; i++ {
		original[i] = byte(i)
	}
	b, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	var got Hash
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got != original {
		t.Fatalf("round-trip mismatch: %x vs %x", got, original)
	}
}

// Only "0x" is a prefix. Another first character must not be skipped.
func TestHexTextPrefix(t *testing.T) {
	for _, tc := range []struct {
		name   string
		digits int
		decode func([]byte) error
	}{
		{"Hash", 2 * HashSize, new(Hash).UnmarshalText},
		{"Nonce", 2 * NonceSize, new(Nonce).UnmarshalText},
		{"TokenStandard", 2 * TokenStandardSize, new(TokenStandard).UnmarshalText},
	} {
		digits := strings.Repeat("a", tc.digits)
		for prefix, valid := range map[string]bool{"": true, "0x": true, "1x": false, "xx": false, "0X": false, "00": false} {
			if err := tc.decode([]byte(prefix + digits)); (err == nil) != valid {
				t.Errorf("%s with prefix %q: %v", tc.name, prefix, err)
			}
		}
	}
}

func TestHeaderJSONNeedsBothV2Prices(t *testing.T) {
	for fields, valid := range map[string]bool{
		`"nextFusionPrice":1000,"nextWorkPrice":1000`: true, `"nextFusionPrice":1000`: false, `"nextWorkPrice":1000`: false,
		`"nextFusionPrice":null,"nextWorkPrice":1000`: false, `"nextFusionPrice":1000,"nextWorkPrice":null`: false,
	} {
		var h Header
		if err := json.Unmarshal([]byte(`{"version":2,`+fields+`}`), &h); (err == nil) != valid {
			t.Errorf("%s: %v", fields, err)
		}
	}
}
