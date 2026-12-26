// SPDX-License-Identifier: MIT

package spv

import (
	"fmt"
	"strings"
)

// ParseAddress returns the bytes of an account address from its text form, z1...
// It checks the length and the checksum, so a mistyped address fails.
func ParseAddress(text string) ([20]byte, error) {
	var address [20]byte
	if !parseBech32("z", text, address[:]) {
		return [20]byte{}, fmt.Errorf("%.60q is not an account address: its prefix, length, a character or the checksum is wrong", text)
	}
	return address, nil
}

// FormatAddress returns the text form of an account address, z1...
func FormatAddress(address [20]byte) string { return formatBech32("z", address[:]) }

// ParseTokenStandard returns the bytes of a token standard from its text form, zts1...
// ZNN is zts1znnxxxxxxxxxxxxx9z4ulx and QSR is zts1qsrxxxxxxxxxxxxxmrhjll. Both have 8
// decimals, so an Amount of 100000000 is 1 ZNN or 1 QSR.
func ParseTokenStandard(text string) ([10]byte, error) {
	var token [10]byte
	if !parseBech32("zts", text, token[:]) {
		return [10]byte{}, fmt.Errorf("%.60q is not a token standard: its prefix, length, a character or the checksum is wrong", text)
	}
	return token, nil
}

// FormatTokenStandard returns the text form of a token standard, zts1...
func FormatTokenStandard(token [10]byte) string { return formatBech32("zts", token[:]) }

// The characters of the values 0 to 31 in BIP 173. The collector's decoder is in
// internal/fetch, which this package does not import because of its network code.
// FuzzParseAddress compares the two.
const bech32Characters = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// formatBech32 encodes raw as in BIP 173. Its length must be a multiple of 5 bytes,
// so that no padding is needed.
func formatBech32(prefix string, raw []byte) string {
	text := []byte(prefix + "1")
	sum := uint32(1)
	add := func(value byte) {
		top := sum >> 25
		sum = sum&0x1ffffff<<5 ^ uint32(value)
		for i, generator := range [...]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3} {
			if top>>i&1 != 0 {
				sum ^= generator
			}
		}
	}
	for _, c := range []byte(prefix) {
		add(c >> 5)
	}
	add(0)
	for _, c := range []byte(prefix) {
		add(c & 31)
	}
	for bit := 0; bit < 8*len(raw); bit += 5 {
		// Read five bits from two neighboring bytes.
		pair := uint16(raw[bit/8]) << 8
		if bit/8+1 < len(raw) {
			pair |= uint16(raw[bit/8+1])
		}
		value := byte(pair >> (11 - bit%8) & 31)
		add(value)
		text = append(text, bech32Characters[value])
	}
	for range 6 {
		add(0)
	}
	sum ^= 1
	for shift := 25; shift >= 0; shift -= 5 {
		text = append(text, bech32Characters[sum>>shift&31])
	}
	return string(text)
}

// parseBech32 fills raw from text and reports whether text is valid. Encoding the
// result again must give the same text. This checks the prefix, the length, every
// character and the checksum. The text can be all uppercase instead.
func parseBech32(prefix, text string, raw []byte) bool {
	if len(text) != len(prefix)+len("1")+8*len(raw)/5+6 {
		return false // first, because a text of many megabytes must not be copied
	}
	lower := strings.ToLower(text)
	if text != lower && text != strings.ToUpper(text) {
		return false
	}
	data := strings.TrimPrefix(lower, prefix+"1")
	for bit := 0; bit < 8*len(raw) && bit/5 < len(data); bit++ {
		value := strings.IndexByte(bech32Characters, data[bit/5])
		raw[bit/8] |= byte(value) >> (4 - bit%5) & 1 << (7 - bit%8)
	}
	return formatBech32(prefix, raw) == lower
}
