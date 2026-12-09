// SPDX-License-Identifier: MIT

package bitcoin

import (
	"bytes"
	"errors"
	"testing"
)

func TestHeaderVectorsRoundTripAndLink(t *testing.T) {
	v := loadVectors(t)
	if len(v.Headers) != 59 {
		t.Fatalf("fixture has %d headers, want 59", len(v.Headers))
	}
	for key, s := range v.Headers {
		raw := decodeHex(t, s)
		h, err := ParseHeader(raw)
		if err != nil {
			t.Fatalf("height %s: %v", key, err)
		}
		if got := h.Bytes(); !bytes.Equal(got[:], raw) {
			t.Errorf("height %s does not re-serialize to its input", key)
		}
	}
	for _, r := range [][2]uint32{{0, 2}, {32234, 32260}, {907179, 907205}} {
		for height := r[0] + 1; height <= r[1]; height++ {
			if v.header(t, height).PrevBlock != v.header(t, height-1).BlockHash() {
				t.Errorf("height %d does not link to height %d", height, height-1)
			}
		}
	}
}

func TestPublishedBlockHashes(t *testing.T) {
	v := loadVectors(t)
	for height, want := range map[uint32]string{
		0: "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
		1: "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048",
		2: "000000006a625f06636b8bb6ac7b960a8d03705d1ace08b1a19da3fdcc99ddbd",
	} {
		if got := v.header(t, height).BlockHash().String(); got != want {
			t.Errorf("height %d hash = %s, want %s", height, got, want)
		}
	}
	g := v.header(t, 0)
	if g.Version != 1 || g.PrevBlock != (Hash{}) || g.Time != 1231006505 || g.Bits != 0x1d00ffff ||
		g.Nonce != 2083236893 || g.MerkleRoot.String() != "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b" {
		t.Errorf("genesis fields differ from the published genesis block: %+v", g)
	}
}

func TestParseHeaderRefusesOtherLengths(t *testing.T) {
	for _, n := range []int{0, 79, 81} {
		if _, err := ParseHeader(make([]byte, n)); !errors.Is(err, ErrEncoding) {
			t.Errorf("%d bytes: got %v, want ErrEncoding", n, err)
		}
	}
}

func TestParseHashUsesDisplayOrder(t *testing.T) {
	const s = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
	h, err := ParseHash(s)
	if err != nil {
		t.Fatal(err)
	}
	if h.String() != s || h[0] != 0x6f || h[31] != 0 {
		t.Errorf("ParseHash(%s) = internal %x", s, h[:])
	}
	for _, bad := range []string{"", s[:63], s + "0", "zz" + s[2:]} {
		if _, err := ParseHash(bad); !errors.Is(err, ErrEncoding) {
			t.Errorf("ParseHash(%q): got %v, want ErrEncoding", bad, err)
		}
	}
}
