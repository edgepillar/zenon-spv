// SPDX-License-Identifier: MIT

package bitcoin

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// MaxTransactionSize bounds a serialization by the 4,000,000-unit block
	// weight limit, which no transaction can exceed.
	MaxTransactionSize = 4_000_000
	// maxStrippedSize is CheckTransaction's bound: the non-witness size
	// times the witness scale factor stays within the block weight limit.
	maxStrippedSize = MaxTransactionSize / 4
	// MaxMoney is Bitcoin Core's MAX_MONEY in satoshis.
	MaxMoney = 21_000_000 * 100_000_000
	// maxCompactSize is Bitcoin Core's MAX_SIZE for CompactSize values.
	maxCompactSize = 0x02000000
)

// ErrTransaction classifies serializations Bitcoin Core would not decode or
// that fail its context-free CheckTransaction rules.
var ErrTransaction = errors.New("bitcoin: invalid transaction")

// OutPoint names a previous transaction output.
type OutPoint struct {
	Hash  Hash
	Index uint32
}

func (o OutPoint) isNull() bool { return o.Hash.isZero() && o.Index == 0xffffffff }

// TxIn is a decoded input. Witness is empty for a non-witness input.
type TxIn struct {
	PreviousOutput  OutPoint
	SignatureScript []byte
	Sequence        uint32
	Witness         [][]byte
}

// TxOut is a decoded output.
type TxOut struct {
	Value    int64
	PkScript []byte
}

// TaprootOutputKey returns the x-only output key of a version 1 witness
// program of 32 bytes (BIP341), the only script shape it reports.
func (o TxOut) TaprootOutputKey() ([32]byte, bool) {
	var key [32]byte
	if len(o.PkScript) != 34 || o.PkScript[0] != 0x51 || o.PkScript[1] != 0x20 {
		return key, false
	}
	copy(key[:], o.PkScript[2:])
	return key, true
}

// Transaction is a decoded, context-free checked transaction. Decoding
// authenticates nothing. VerifyTxInclusion binds the non-witness transaction
// to a verified header and returns it without witness data, which the
// header's Merkle root does not commit to. Scripts, signatures, amounts spent
// and other contextual rules are unchecked.
type Transaction struct {
	Version  int32
	Inputs   []TxIn
	Outputs  []TxOut
	LockTime uint32
	stripped []byte
	raw      []byte
}

// ParseTransaction decodes exactly one serialization, with or without
// witness data, as Bitcoin Core's UnserializeTransaction does, and applies
// CheckTransaction. CompactSize values must be minimally encoded. It also
// refuses a transaction heavier than the block weight limit, which no block
// can hold. Decoded slices are copies; raw may be reused afterwards.
func ParseTransaction(raw []byte) (*Transaction, error) {
	if len(raw) > MaxTransactionSize {
		return nil, fmt.Errorf("%w: %d bytes exceed %d", ErrTransaction, len(raw), MaxTransactionSize)
	}
	r := &txReader{b: raw}
	tx := &Transaction{Version: int32(r.u32())}
	witness := len(raw) >= 6 && raw[4] == 0 && raw[5] == 1
	if len(raw) >= 5 && raw[4] == 0 && !witness {
		return nil, fmt.Errorf("%w: no inputs or unknown optional data", ErrTransaction)
	}
	if witness {
		r.take(2)
	}
	bodyStart := r.off
	tx.Inputs = make([]TxIn, r.count(41))
	for i := range tx.Inputs {
		in := &tx.Inputs[i]
		copy(in.PreviousOutput.Hash[:], r.take(32))
		in.PreviousOutput.Index = r.u32()
		in.SignatureScript = r.bytes()
		in.Sequence = r.u32()
	}
	tx.Outputs = make([]TxOut, r.count(9))
	for i := range tx.Outputs {
		tx.Outputs[i].Value = int64(r.u64())
		tx.Outputs[i].PkScript = r.bytes()
	}
	bodyEnd := r.off
	if witness {
		present := false
		for i := range tx.Inputs {
			items := make([][]byte, r.count(1))
			for j := range items {
				items[j] = r.bytes()
			}
			tx.Inputs[i].Witness = items
			present = present || len(items) > 0
		}
		if r.err == nil && !present {
			return nil, fmt.Errorf("%w: superfluous witness record", ErrTransaction)
		}
	}
	tx.LockTime = r.u32()
	switch {
	case r.err != nil:
		return nil, r.err
	case r.off != len(raw):
		return nil, fmt.Errorf("%w: %d trailing bytes", ErrTransaction, len(raw)-r.off)
	}
	tx.raw = append([]byte(nil), raw...)
	if witness {
		tx.stripped = make([]byte, 0, 8+bodyEnd-bodyStart)
		tx.stripped = append(tx.stripped, raw[:4]...)
		tx.stripped = append(tx.stripped, raw[bodyStart:bodyEnd]...)
		tx.stripped = append(tx.stripped, raw[len(raw)-4:]...)
	} else {
		tx.stripped = tx.raw
	}
	if err := tx.check(); err != nil {
		return nil, err
	}
	return tx, nil
}

// check applies Bitcoin Core's CheckTransaction.
func (tx *Transaction) check() error {
	switch {
	case len(tx.Inputs) == 0:
		return fmt.Errorf("%w: no inputs", ErrTransaction)
	case len(tx.Outputs) == 0:
		return fmt.Errorf("%w: no outputs", ErrTransaction)
	case len(tx.stripped) > maxStrippedSize:
		return fmt.Errorf("%w: non-witness size %d exceeds %d", ErrTransaction, len(tx.stripped), maxStrippedSize)
	case tx.weight() > MaxTransactionSize:
		return fmt.Errorf("%w: weight %d exceeds the block weight limit %d", ErrTransaction, tx.weight(), MaxTransactionSize)
	}
	var total int64
	for i, out := range tx.Outputs {
		if out.Value < 0 || out.Value > MaxMoney {
			return fmt.Errorf("%w: output %d value %d is out of range", ErrTransaction, i, out.Value)
		}
		if total += out.Value; total > MaxMoney {
			return fmt.Errorf("%w: output total exceeds the money supply", ErrTransaction)
		}
	}
	seen := make(map[OutPoint]struct{}, len(tx.Inputs))
	for i, in := range tx.Inputs {
		if _, dup := seen[in.PreviousOutput]; dup {
			return fmt.Errorf("%w: input %d spends a duplicate outpoint", ErrTransaction, i)
		}
		seen[in.PreviousOutput] = struct{}{}
	}
	if tx.IsCoinbase() {
		if n := len(tx.Inputs[0].SignatureScript); n < 2 || n > 100 {
			return fmt.Errorf("%w: coinbase script has %d bytes", ErrTransaction, n)
		}
		return nil
	}
	for i, in := range tx.Inputs {
		if in.PreviousOutput.isNull() {
			return fmt.Errorf("%w: input %d spends the null outpoint", ErrTransaction, i)
		}
	}
	return nil
}

// weight is the BIP141 weight: the non-witness size counts four times and
// witness bytes once.
func (tx *Transaction) weight() int { return 3*len(tx.stripped) + len(tx.raw) }

// withoutWitness drops witness data from a transaction this package just
// decoded, leaving what its txid commits to.
func (tx *Transaction) withoutWitness() *Transaction {
	for i := range tx.Inputs {
		tx.Inputs[i].Witness = nil
	}
	tx.raw = tx.stripped
	return tx
}

// IsCoinbase reports one input spending the null outpoint.
func (tx *Transaction) IsCoinbase() bool {
	return len(tx.Inputs) == 1 && tx.Inputs[0].PreviousOutput.isNull()
}

// HasWitness reports a witness serialization.
func (tx *Transaction) HasWitness() bool { return len(tx.raw) != len(tx.stripped) }

// TxID hashes the non-witness serialization.
func (tx *Transaction) TxID() Hash { return DoubleSHA256(tx.stripped) }

// WTxID hashes the full serialization; it equals TxID without witness data.
func (tx *Transaction) WTxID() Hash { return DoubleSHA256(tx.raw) }

// Stripped returns a copy of the non-witness serialization.
func (tx *Transaction) Stripped() []byte { return append([]byte(nil), tx.stripped...) }

// txReader decodes little-endian fields and records the first failure.
type txReader struct {
	b   []byte
	off int
	err error
}

func (r *txReader) fail(format string, args ...any) {
	if r.err == nil {
		r.err = fmt.Errorf("%w: "+format, append([]any{ErrTransaction}, args...)...)
	}
}

func (r *txReader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.b)-r.off {
		r.fail("truncated at byte %d", r.off)
		return nil
	}
	out := r.b[r.off : r.off+n]
	r.off += n
	return out
}

func (r *txReader) u32() uint32 {
	if b := r.take(4); b != nil {
		return binary.LittleEndian.Uint32(b)
	}
	return 0
}

func (r *txReader) u64() uint64 {
	if b := r.take(8); b != nil {
		return binary.LittleEndian.Uint64(b)
	}
	return 0
}

// compactSize mirrors ReadCompactSize with its canonical and range checks.
func (r *txReader) compactSize() uint64 {
	prefix := r.take(1)
	if prefix == nil {
		return 0
	}
	var value, minimum uint64
	switch prefix[0] {
	case 0xfd:
		if b := r.take(2); b != nil {
			value, minimum = uint64(binary.LittleEndian.Uint16(b)), 0xfd
		}
	case 0xfe:
		if b := r.take(4); b != nil {
			value, minimum = uint64(binary.LittleEndian.Uint32(b)), 0x10000
		}
	case 0xff:
		if b := r.take(8); b != nil {
			value, minimum = binary.LittleEndian.Uint64(b), 0x100000000
		}
	default:
		return uint64(prefix[0])
	}
	switch {
	case r.err != nil:
		return 0
	case value < minimum:
		r.fail("non-canonical CompactSize at byte %d", r.off)
		return 0
	case value > maxCompactSize:
		r.fail("CompactSize %d exceeds %d", value, maxCompactSize)
		return 0
	}
	return value
}

// count reads a vector length and refuses one that the remaining bytes
// cannot hold at minSize bytes per element, before allocating it.
func (r *txReader) count(minSize int) int {
	n := r.compactSize()
	if r.err == nil && n > uint64((len(r.b)-r.off)/minSize) {
		r.fail("%d elements cannot fit in %d bytes", n, len(r.b)-r.off)
	}
	if r.err != nil {
		return 0
	}
	return int(n)
}

// bytes reads a CompactSize-prefixed byte string and copies it.
func (r *txReader) bytes() []byte {
	n := r.compactSize()
	if r.err != nil {
		return nil
	}
	if n > uint64(len(r.b)-r.off) {
		r.fail("truncated at byte %d", r.off)
		return nil
	}
	return append([]byte{}, r.take(int(n))...)
}
