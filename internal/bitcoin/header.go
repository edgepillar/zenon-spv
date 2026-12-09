// SPDX-License-Identifier: MIT

package bitcoin

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// HeaderSize is the consensus serialization size of a block header.
const HeaderSize = 80

// ErrEncoding classifies malformed header or hash encodings.
var ErrEncoding = errors.New("bitcoin: malformed encoding")

// Hash is a double-SHA-256 digest in internal byte order, the order in which
// Bitcoin hashes and serializes it. Explorers display the reversed order.
type Hash [32]byte

// String returns the conventional display form: reversed bytes in hex.
func (h Hash) String() string {
	var display [32]byte
	for i := range h {
		display[i] = h[len(h)-1-i]
	}
	return hex.EncodeToString(display[:])
}

// ParseHash decodes a 64-character display-order hex string.
func ParseHash(s string) (Hash, error) {
	var h Hash
	if len(s) != 2*len(h) {
		return h, fmt.Errorf("%w: hash must be %d hex characters", ErrEncoding, 2*len(h))
	}
	display, err := hex.DecodeString(s)
	if err != nil {
		return h, fmt.Errorf("%w: hash is not hex", ErrEncoding)
	}
	for i := range h {
		h[i] = display[len(h)-1-i]
	}
	return h, nil
}

// DoubleSHA256 returns SHA-256(SHA-256(data)).
func DoubleSHA256(data []byte) Hash {
	first := sha256.Sum256(data)
	return Hash(sha256.Sum256(first[:]))
}

// Header is a decoded block header. Decoding authenticates nothing.
type Header struct {
	Version    int32
	PrevBlock  Hash
	MerkleRoot Hash
	Time       uint32
	Bits       uint32
	Nonce      uint32
}

// ParseHeader decodes exactly one 80-byte consensus serialization.
func ParseHeader(raw []byte) (Header, error) {
	if len(raw) != HeaderSize {
		return Header{}, fmt.Errorf("%w: header must be %d bytes, got %d", ErrEncoding, HeaderSize, len(raw))
	}
	var h Header
	h.Version = int32(binary.LittleEndian.Uint32(raw[0:4]))
	copy(h.PrevBlock[:], raw[4:36])
	copy(h.MerkleRoot[:], raw[36:68])
	h.Time = binary.LittleEndian.Uint32(raw[68:72])
	h.Bits = binary.LittleEndian.Uint32(raw[72:76])
	h.Nonce = binary.LittleEndian.Uint32(raw[76:80])
	return h, nil
}

// Bytes returns the 80-byte consensus serialization.
func (h Header) Bytes() [HeaderSize]byte {
	var raw [HeaderSize]byte
	binary.LittleEndian.PutUint32(raw[0:4], uint32(h.Version))
	copy(raw[4:36], h.PrevBlock[:])
	copy(raw[36:68], h.MerkleRoot[:])
	binary.LittleEndian.PutUint32(raw[68:72], h.Time)
	binary.LittleEndian.PutUint32(raw[72:76], h.Bits)
	binary.LittleEndian.PutUint32(raw[76:80], h.Nonce)
	return raw
}

// BlockHash returns the double-SHA-256 of the serialized header.
func (h Header) BlockHash() Hash {
	raw := h.Bytes()
	return DoubleSHA256(raw[:])
}
