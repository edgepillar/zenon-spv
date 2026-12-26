// SPDX-License-Identifier: MIT

package spv_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/edgepillar/zenon-spv"
	"github.com/edgepillar/zenon-spv/internal/fetch"
)

// The expected bytes come from an independent Python decoder.
func TestAddressTextMatchesIndependentVectors(t *testing.T) {
	raw, err := os.ReadFile("internal/fetch/testdata/bech32-address-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Vectors []struct {
			Encoded string `json:"encoded"`
			Decoded string `json:"decoded_hex"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &document); err != nil || len(document.Vectors) != 49 {
		t.Fatalf("%d vectors, %v", len(document.Vectors), err)
	}
	for _, v := range document.Vectors {
		address, err := spv.ParseAddress(v.Encoded)
		if err != nil || hex.EncodeToString(address[:]) != v.Decoded || spv.FormatAddress(address) != v.Encoded {
			t.Errorf("%s: %x, %s, %v", v.Encoded, address, spv.FormatAddress(address), err)
		}
		if upper, err := spv.ParseAddress(strings.ToUpper(v.Encoded)); err != nil || upper != address {
			t.Errorf("uppercase %s: %x, %v", v.Encoded, upper, err)
		}
	}
}

// The raw token of the recorded block and its text come from go-zenon.
func TestTokenStandardText(t *testing.T) {
	_, block := acceptedSegment(t)
	const znn = "zts1znnxxxxxxxxxxxxx9z4ulx"
	if token, err := spv.ParseTokenStandard(znn); err != nil || token != block.TokenStandard || spv.FormatTokenStandard(token) != znn {
		t.Errorf("%x, %s, %v", token, spv.FormatTokenStandard(token), err)
	}
	const qsr = "zts1qsrxxxxxxxxxxxxxmrhjll"
	if token, err := spv.ParseTokenStandard(qsr); err != nil || spv.FormatTokenStandard(token) != qsr {
		t.Errorf("%x, %s, %v", token, spv.FormatTokenStandard(token), err)
	}
}

func TestInvalidTextIsRefused(t *testing.T) {
	if _, err := spv.ParseAddress(strings.Repeat("\x00", 1<<20)); err == nil || len(err.Error()) > 400 {
		t.Errorf("a long text gave %v", err)
	}
	const address, token = "z1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqsggv2f", "zts1znnxxxxxxxxxxxxx9z4ulx"
	for _, text := range []string{
		"", "z1", "z", address[:39], address + "q", address[1:], " " + address, address + "\n", token,
		"Z" + address[1:], address[:10] + "Q" + address[11:], address[:39] + "g", address[:5] + "p" + address[6:],
		address[:5] + "b" + address[6:],
		// The lowercase form of the Kelvin sign U+212A is k, which makes this a valid address.
		"Z1QP84WSZUPNP94EWJLMH\u212a5FHYUZHZD4F4T6FKYY",
	} {
		if got, err := spv.ParseAddress(text); err == nil || got != [20]byte{} {
			t.Errorf("ParseAddress(%q) = %x, %v", text, got, err)
		}
	}
	for _, text := range []string{"", "zts1", address, token[:25], token + "x", "z" + token[3:], token[:6] + "z" + token[7:]} {
		if got, err := spv.ParseTokenStandard(text); err == nil || got != [10]byte{} {
			t.Errorf("ParseTokenStandard(%q) = %x, %v", text, got, err)
		}
	}
}

// A program can get a text of many megabytes from a node or a customer.
func TestLongTextIsNotCopied(t *testing.T) {
	text := strings.Repeat("Aa", 4<<20) // changing the case of this text needs a copy
	for name, parse := range map[string]func() error{
		"address":        func() error { _, err := spv.ParseAddress(text); return err },
		"token standard": func() error { _, err := spv.ParseTokenStandard(text); return err },
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := parse()
		runtime.ReadMemStats(&after)
		if used := after.TotalAlloc - before.TotalAlloc; err == nil || used > 1<<20 {
			t.Errorf("%s: %v, %d bytes for a text of %d", name, err, used, len(text))
		}
	}
}

// The collector has a decoder of its own. Both must agree on every text.
func FuzzParseAddress(f *testing.F) {
	for _, text := range []string{"", "z1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqsggv2f", "Z1QXEMDEDDEDXPYLLARXXXXXXXXXXXXXXXSY3FMG", "zts1znnxxxxxxxxxxxxx9z4ulx", "z1\x80"} {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		address, err := spv.ParseAddress(text)
		want, wantErr := fetch.DecodeZenonAddress(text)
		if (err == nil) != (wantErr == nil) || address != want {
			t.Fatalf("%q: %x %v, collector %x %v", text, address, err, want, wantErr)
		}
		if err == nil && spv.FormatAddress(address) != strings.ToLower(text) {
			t.Fatalf("%q became %s", text, spv.FormatAddress(address))
		}
	})
}
