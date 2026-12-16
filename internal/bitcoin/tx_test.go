// SPDX-License-Identifier: MIT

package bitcoin

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"
)

type provenTransaction struct {
	TxID   string   `json:"txid"`
	Raw    string   `json:"raw"`
	Pos    uint32   `json:"pos"`
	Merkle []string `json:"merkle"`
}

type transactionVectors struct {
	Description string            `json:"description"`
	Height      uint32            `json:"height"`
	Transaction provenTransaction `json:"transaction"`
	Coinbase    provenTransaction `json:"coinbase"`
}

func loadTransactionVectors(t *testing.T) transactionVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/mainnet-transactions.json")
	if err != nil {
		t.Fatal(err)
	}
	var v transactionVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (p provenTransaction) branch(t *testing.T) []Hash {
	t.Helper()
	var out []Hash
	for _, s := range p.Merkle {
		h, err := ParseHash(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, h)
	}
	return out
}

func parse(t *testing.T, raw []byte) *Transaction {
	t.Helper()
	tx, err := ParseTransaction(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func appendCompactSize(b []byte, n uint64) []byte {
	switch {
	case n < 0xfd:
		return append(b, byte(n))
	case n <= 0xffff:
		return binary.LittleEndian.AppendUint16(append(b, 0xfd), uint16(n))
	case n <= 0xffffffff:
		return binary.LittleEndian.AppendUint32(append(b, 0xfe), uint32(n))
	}
	return binary.LittleEndian.AppendUint64(append(b, 0xff), n)
}

// encode is an independent serializer for the test transactions.
func encode(tx *Transaction, witness bool) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(tx.Version))
	if witness {
		b = append(b, 0, 1)
	}
	b = appendCompactSize(b, uint64(len(tx.Inputs)))
	for _, in := range tx.Inputs {
		b = append(b, in.PreviousOutput.Hash[:]...)
		b = binary.LittleEndian.AppendUint32(b, in.PreviousOutput.Index)
		b = append(appendCompactSize(b, uint64(len(in.SignatureScript))), in.SignatureScript...)
		b = binary.LittleEndian.AppendUint32(b, in.Sequence)
	}
	b = appendCompactSize(b, uint64(len(tx.Outputs)))
	for _, out := range tx.Outputs {
		b = binary.LittleEndian.AppendUint64(b, uint64(out.Value))
		b = append(appendCompactSize(b, uint64(len(out.PkScript))), out.PkScript...)
	}
	if witness {
		for _, in := range tx.Inputs {
			b = appendCompactSize(b, uint64(len(in.Witness)))
			for _, item := range in.Witness {
				b = append(appendCompactSize(b, uint64(len(item))), item...)
			}
		}
	}
	return binary.LittleEndian.AppendUint32(b, tx.LockTime)
}

func TestParseBlock100000Transactions(t *testing.T) {
	v := loadVectors(t)
	_, txs, ids := v.block100000(t)
	for i, raw := range txs {
		tx := parse(t, raw)
		if tx.TxID() != ids[i] || tx.WTxID() != ids[i] || tx.HasWitness() || !bytes.Equal(tx.Stripped(), raw) {
			t.Errorf("transaction %d identifiers or serialization differ", i)
		}
		if tx.IsCoinbase() != (i == 0) {
			t.Errorf("transaction %d: IsCoinbase = %v", i, tx.IsCoinbase())
		}
		if !bytes.Equal(encode(tx, false), raw) {
			t.Errorf("transaction %d does not re-encode to its input", i)
		}
	}
}

func TestParseSegwitTransactions(t *testing.T) {
	v := loadTransactionVectors(t)
	for name, tc := range map[string]struct {
		proven   provenTransaction
		coinbase bool
		witness  int
	}{
		"taproot key-path spend": {v.Transaction, false, 64},
		"segwit coinbase":        {v.Coinbase, true, 32},
	} {
		t.Run(name, func(t *testing.T) {
			raw := decodeHex(t, tc.proven.Raw)
			tx := parse(t, raw)
			if !tx.HasWitness() || tx.TxID().String() != tc.proven.TxID || tx.WTxID() != DoubleSHA256(raw) || tx.WTxID() == tx.TxID() {
				t.Fatal("witness identifiers differ from the published transaction")
			}
			if tx.IsCoinbase() != tc.coinbase || len(tx.Inputs) != 1 || len(tx.Inputs[0].Witness) != 1 || len(tx.Inputs[0].Witness[0]) != tc.witness {
				t.Fatalf("unexpected shape: coinbase %v, inputs %+v", tx.IsCoinbase(), tx.Inputs)
			}
			if !bytes.Equal(encode(tx, true), raw) {
				t.Fatal("the transaction does not re-encode to its input")
			}
			stripped := parse(t, tx.Stripped())
			if stripped.HasWitness() || stripped.TxID() != tx.TxID() || !bytes.Equal(encode(tx, false), tx.Stripped()) {
				t.Fatal("the non-witness serialization differs")
			}
		})
	}
}

// The published segwit transaction binds to H907200, which a chain from the
// H907190 checkpoint buries under five successors.
func TestSegwitTransactionBuriedInVerifiedChain(t *testing.T) {
	v, tv := loadVectors(t), loadTransactionVectors(t)
	c := newChain(t, MainNet(), v.checkpoint(t, 907190, 905184))
	if err := c.Extend(v.headers(t, 907191, 907205)); err != nil {
		t.Fatal(err)
	}
	header := v.header(t, tv.Height)
	tx, err := VerifyTxInclusion(header.MerkleRoot, TxInclusion{
		Tx: decodeHex(t, tv.Transaction.Raw), Index: tv.Transaction.Pos, Branch: tv.Transaction.branch(t),
		Coinbase: decodeHex(t, tv.Coinbase.Raw), CoinbaseBranch: tv.Coinbase.branch(t),
	})
	if err != nil || tx.TxID().String() != tv.Transaction.TxID {
		t.Fatalf("VerifyTxInclusion = %v", err)
	}
	keys := 0
	for _, out := range tx.Outputs {
		if _, ok := out.TaprootOutputKey(); ok {
			keys++
		}
	}
	if keys == 0 {
		t.Error("the selected transaction has a taproot output")
	}
	now := time.Unix(int64(v.header(t, 907205).Time), 0)
	if got, err := c.Burial(tv.Height, header.BlockHash(), now, time.Hour); err != nil || got != 6 {
		t.Errorf("Burial = %d, %v; want 6", got, err)
	}
}

// The header's Merkle root commits to the txid, so VerifyTxInclusion must
// return exactly the non-witness transaction even from a witness proof.
func TestTxInclusionReturnsOnlyCommittedData(t *testing.T) {
	v, tv := loadVectors(t), loadTransactionVectors(t)
	header := v.header(t, tv.Height)
	raw := decodeHex(t, tv.Transaction.Raw)
	if !parse(t, raw).HasWitness() {
		t.Fatal("the fixture must be a witness serialization")
	}
	got, err := VerifyTxInclusion(header.MerkleRoot, TxInclusion{
		Tx: raw, Index: tv.Transaction.Pos, Branch: tv.Transaction.branch(t),
		Coinbase: decodeHex(t, tv.Coinbase.Raw), CoinbaseBranch: tv.Coinbase.branch(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := parse(t, parse(t, raw).Stripped())
	if got.HasWitness() || got.WTxID() != got.TxID() || !reflect.DeepEqual(got, want) {
		t.Fatal("the returned transaction carries data the Merkle root does not commit to")
	}
	for i, in := range got.Inputs {
		if len(in.Witness) != 0 {
			t.Errorf("input %d keeps %d witness items", i, len(in.Witness))
		}
	}
}

// Weight counts the non-witness size four times. A transaction at the
// block weight limit parses; one unit more cannot be in any block.
func TestParseTransactionWeightLimit(t *testing.T) {
	tx := validSpend()
	tx.Outputs[0].PkScript = make([]byte, 400_000)
	stripped := len(encode(tx, false))
	// The witness adds a 2-byte marker, a 1-byte item count and a 5-byte
	// CompactSize length before the item itself.
	tx.Inputs[0].Witness = [][]byte{make([]byte, MaxTransactionSize-4*stripped-8)}
	for _, extra := range []int{0, 1} {
		item := make([]byte, len(tx.Inputs[0].Witness[0])+extra)
		tx.Inputs[0].Witness[0] = item
		raw := encode(tx, true)
		weight := 3*len(encode(tx, false)) + len(raw)
		if weight != MaxTransactionSize+extra || len(raw) > MaxTransactionSize {
			t.Fatalf("fixture weight %d, size %d", weight, len(raw))
		}
		_, err := ParseTransaction(raw)
		if extra == 0 && err != nil {
			t.Errorf("weight %d: %v", weight, err)
		}
		if extra == 1 && !errors.Is(err, ErrTransaction) {
			t.Errorf("weight %d: got %v, want ErrTransaction", weight, err)
		}
	}
}

func validSpend() *Transaction {
	return &Transaction{
		Version: 2,
		Inputs: []TxIn{{
			PreviousOutput: OutPoint{Hash: DoubleSHA256([]byte("previous")), Index: 1},
			Sequence:       0xfffffffd,
		}},
		Outputs:  []TxOut{{Value: 1000, PkScript: append([]byte{0x51, 0x20}, make([]byte, 32)...)}},
		LockTime: 0,
	}
}

func TestParseTransactionRefusals(t *testing.T) {
	if _, err := ParseTransaction(encode(validSpend(), false)); err != nil {
		t.Fatalf("the base spend must parse: %v", err)
	}
	null := OutPoint{Index: 0xffffffff}
	structural := map[string]func(*Transaction){
		"no outputs":        func(tx *Transaction) { tx.Outputs = nil },
		"negative value":    func(tx *Transaction) { tx.Outputs[0].Value = -1 },
		"value above money": func(tx *Transaction) { tx.Outputs[0].Value = MaxMoney + 1 },
		"total above money": func(tx *Transaction) {
			tx.Outputs = []TxOut{{Value: MaxMoney}, {Value: 1}}
		},
		"duplicate inputs": func(tx *Transaction) { tx.Inputs = append(tx.Inputs, tx.Inputs[0]) },
		"null spend":       func(tx *Transaction) { tx.Inputs = append(tx.Inputs, TxIn{PreviousOutput: null}) },
		"short coinbase":   func(tx *Transaction) { tx.Inputs[0] = TxIn{PreviousOutput: null, SignatureScript: []byte{1}} },
		"long coinbase": func(tx *Transaction) {
			tx.Inputs[0] = TxIn{PreviousOutput: null, SignatureScript: make([]byte, 101)}
		},
		"stripped size": func(tx *Transaction) { tx.Outputs[0].PkScript = make([]byte, maxStrippedSize) },
	}
	for name, mutate := range structural {
		tx := validSpend()
		mutate(tx)
		if _, err := ParseTransaction(encode(tx, false)); !errors.Is(err, ErrTransaction) {
			t.Errorf("%s: got %v, want ErrTransaction", name, err)
		}
	}
	base := encode(validSpend(), false)
	empty := validSpend()
	empty.Inputs[0].Witness = [][]byte{}
	unknownFlag := encode(&Transaction{Version: 2, Inputs: validSpend().Inputs, Outputs: validSpend().Outputs}, true)
	unknownFlag[5] = 2
	noInputs := validSpend()
	noInputs.Inputs = nil
	serialized := map[string][]byte{
		"no inputs":             encode(noInputs, false),
		"superfluous witness":   encode(empty, true),
		"unknown flag":          unknownFlag,
		"trailing byte":         append(slices.Clone(base), 0),
		"truncated":             base[:len(base)-1],
		"non-canonical count":   slices.Concat(base[:4], []byte{0xfd, 1, 0}, base[5:]),
		"count beyond input":    slices.Concat(base[:4], []byte{0xfd, 0xff, 0xff}, base[5:]),
		"size above MAX_SIZE":   slices.Concat(base[:41], []byte{0xfe, 1, 0, 0, 2}, base[42:]),
		"above the size bound":  make([]byte, MaxTransactionSize+1),
		"empty":                 nil,
		"version only":          base[:4],
		"marker without inputs": slices.Concat(base[:4], []byte{0}),
		"4-byte count beyond":   slices.Concat(base[:4], []byte{0xfe, 0, 0, 1, 0}, base[5:]),
		"non-canonical 8-byte":  slices.Concat(base[:4], []byte{0xff, 1, 0, 0, 0, 0, 0, 0, 0}, base[5:]),
		"truncated CompactSize": slices.Concat(base[:4], []byte{0xfe, 1}),
		"script beyond input":   slices.Concat(base[:41], []byte{0x7f}, base[42:]),
		"output beyond input":   base[:50],
	}
	for name, raw := range serialized {
		if _, err := ParseTransaction(raw); !errors.Is(err, ErrTransaction) {
			t.Errorf("%s: got %v, want ErrTransaction", name, err)
		}
	}
}

func TestParseTransactionCopiesInput(t *testing.T) {
	raw := encode(validSpend(), false)
	tx := parse(t, raw)
	id := tx.TxID()
	for i := range raw {
		raw[i] ^= 0xff
	}
	if tx.TxID() != id || tx.Outputs[0].PkScript[0] != 0x51 {
		t.Fatal("the decoded transaction aliases its input")
	}
}

func TestTaprootOutputKey(t *testing.T) {
	key := DoubleSHA256([]byte("key"))
	for name, tc := range map[string]struct {
		script []byte
		ok     bool
	}{
		"version 1, 32 bytes": {append([]byte{0x51, 0x20}, key[:]...), true},
		"version 0, 32 bytes": {append([]byte{0x00, 0x20}, key[:]...), false},
		"version 1, 31 bytes": {append([]byte{0x51, 0x1f}, key[:31]...), false},
		"trailing byte":       {append(append([]byte{0x51, 0x20}, key[:]...), 0), false},
	} {
		got, ok := TxOut{PkScript: tc.script}.TaprootOutputKey()
		if ok != tc.ok || (ok && got != [32]byte(key)) {
			t.Errorf("%s: %x, %v", name, got, ok)
		}
	}
}

// A witness serialization can strip to exactly 64 bytes, so the refusal must
// also apply after decoding.
func TestTxInclusionRefusesStripped64ByteTransaction(t *testing.T) {
	v := loadVectors(t)
	header, txs, ids := v.block100000(t)
	tx := validSpend()
	tx.Outputs[0].PkScript = []byte{0x51, 0x02, 0x4e, 0x73}
	tx.Inputs[0].Witness = [][]byte{make([]byte, 64)}
	raw := encode(tx, true)
	if stripped := parse(t, raw).Stripped(); len(stripped) != 64 || len(raw) == 64 {
		t.Fatalf("fixture strips to %d bytes from %d", len(stripped), len(raw))
	}
	_, branch := merkleBranch(ids, 2)
	_, coinbaseBranch := merkleBranch(ids, 0)
	_, err := VerifyTxInclusion(header.MerkleRoot, TxInclusion{
		Tx: raw, Index: 2, Branch: branch, Coinbase: txs[0], CoinbaseBranch: coinbaseBranch,
	})
	if !errors.Is(err, ErrAmbiguousTransaction) {
		t.Errorf("got %v, want ErrAmbiguousTransaction", err)
	}
}

// Every accepted serialization must be the canonical encoding of what was
// decoded, so two byte strings never decode to the same transaction.
func FuzzParseTransaction(f *testing.F) {
	var headers mainnetVectors
	var proven transactionVectors
	for path, into := range map[string]any{
		"testdata/mainnet-vectors.json":      &headers,
		"testdata/mainnet-transactions.json": &proven,
	} {
		data, err := os.ReadFile(path)
		if err == nil {
			err = json.Unmarshal(data, into)
		}
		if err != nil {
			f.Fatal(err)
		}
	}
	for _, s := range append(headers.Block100000.Txs, proven.Transaction.Raw, proven.Coinbase.Raw) {
		raw, err := hex.DecodeString(s)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add(encode(validSpend(), false))
	witness := validSpend()
	witness.Inputs[0].Witness = [][]byte{make([]byte, 64)}
	f.Add(encode(witness, true))
	f.Fuzz(func(t *testing.T, raw []byte) {
		tx, err := ParseTransaction(raw)
		if err != nil {
			if !errors.Is(err, ErrTransaction) {
				t.Fatalf("unclassified error: %v", err)
			}
			return
		}
		if !bytes.Equal(encode(tx, tx.HasWitness()), raw) {
			t.Fatal("an accepted serialization is not canonical")
		}
		stripped, err := ParseTransaction(tx.Stripped())
		if err != nil || stripped.HasWitness() || stripped.TxID() != tx.TxID() || tx.WTxID() != DoubleSHA256(raw) {
			t.Fatalf("inconsistent identifiers: %v", err)
		}
	})
}
