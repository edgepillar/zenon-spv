package fetch

import (
	"encoding/hex"
	"testing"
)

func TestDecodeZenonAddress_AllZeros(t *testing.T) {
	// The all-zeros address — expected because every char "q" decodes to 0.
	got, err := DecodeZenonAddress("z1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqsggv2f")
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	for i, b := range got {
		if b != 0 {
			t.Fatalf("byte %d = %#x, want 0", i, b)
		}
	}
}

func TestDecodeZenonAddress_PinnedSamples(t *testing.T) {
	// Sample addresses from the mainnet genesis Momentum content.
	// First few bytes pinned; we don't enumerate full payloads — we
	// trust the decoder's round-trip via the recompute test below.
	// Reference values cross-checked against a Python bech32 decoder
	// that successfully reproduced the mainnet genesis content hash
	// (14094 addresses → SHA3-256 → Momentum.ComputeHash MATCH).
	cases := []struct {
		addr string
		full string
	}{
		{"z1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqsggv2f", "0000000000000000000000000000000000000000"},
		{"z1qqqq9uqcfxnvjsthd2vwdpnrnearsfzxqn7d54", "000002f01849a6c941776a98e686639e7a382446"},
		{"z1qxemdeddedxaccelerat0rxxxxxxxxxxp4tk22", "01b3b6e5adcb4ddc633fc8fab78cc6318c6318c6"},
	}
	for _, tc := range cases {
		got, err := DecodeZenonAddress(tc.addr)
		if err != nil {
			t.Errorf("decode(%q): %v", tc.addr, err)
			continue
		}
		if hex.EncodeToString(got[:]) != tc.full {
			t.Errorf("decode(%q): got %s want %s", tc.addr, hex.EncodeToString(got[:]), tc.full)
		}
	}
}

func TestDecodeZenonAddress_Errors(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"no_separator", "qqqqqq"},
		{"wrong_hrp", "x1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqsggv2f"},
		{"bad_char", "z1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbsggv2f"}, // "b" not in charset
		{"bad_checksum", "z1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqsggv2g"},
		{"mixed_case", "z1Qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqsggv2f"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeZenonAddress(tc.in); err == nil {
				t.Errorf("expected error for %q", tc.in)
			}
		})
	}
}

// encodeBech32 returns text with a valid checksum, so only its payload can be wrong.
func encodeBech32(hrp string, values []byte) string {
	sum := bech32Polymod(bech32HrpExpand(hrp), values, make([]byte, 6)) ^ 1
	text := []byte(hrp + "1")
	for _, v := range values {
		text = append(text, bech32Charset[v])
	}
	for shift := 25; shift >= 0; shift -= 5 {
		text = append(text, bech32Charset[sum>>shift&31])
	}
	return string(text)
}

func TestBech32PayloadLength(t *testing.T) {
	address := func(s string) error { _, err := DecodeZenonAddress(s); return err }
	token := func(s string) error { _, err := decodeZTS(s); return err }
	for _, tc := range []struct {
		hrp    string
		decode func(string) error
		length int
	}{{"z", address, 32}, {"zts", token, 16}} {
		for _, n := range []int{0, 8, 16, 24, 31, 32, 33, 40} {
			if err := tc.decode(encodeBech32(tc.hrp, make([]byte, n))); (err == nil) != (n == tc.length) {
				t.Errorf("%s with %d characters: %v", tc.hrp, n, err)
			}
		}
	}
	// A peer can send any character. It must not reach the lookup table.
	for _, s := range []string{"z1\u00e9qqqqqqqq", "z1qqqqqqq\xff", "z1qqqqqqqb",
		// The lowercase form of the Kelvin sign U+212A is k, which makes this a valid address.
		"Z1QP84WSZUPNP94EWJLMH\u212a5FHYUZHZD4F4T6FKYY"} {
		if address(s) == nil {
			t.Errorf("%q accepted", s)
		}
	}
}
