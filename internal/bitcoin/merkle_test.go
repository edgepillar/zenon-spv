// SPDX-License-Identifier: MIT

package bitcoin

import (
	"errors"
	"slices"
	"testing"
)

func TestTxInclusionInBlock100000(t *testing.T) {
	v := loadVectors(t)
	header, txs, ids := v.block100000(t)
	if header.BlockHash().String() != "000000000003ba27aa200b1cecaad478d2b00432346c3f1f3986da1afd33e506" {
		t.Fatal("fixture header is not block 100000")
	}
	_, coinbaseBranch := merkleBranch(ids, 0)
	for i, tx := range txs {
		root, branch := merkleBranch(ids, i)
		if root != header.MerkleRoot {
			t.Fatal("reference tree does not reach the header's Merkle root")
		}
		got, err := VerifyTxInclusion(header.MerkleRoot, TxInclusion{
			Tx: tx, Index: uint32(i), Branch: branch, Coinbase: txs[0], CoinbaseBranch: coinbaseBranch,
		})
		if err != nil || got.TxID() != ids[i] {
			t.Fatalf("transaction %d: %v", i, err)
		}
	}
}

func TestTxInclusionRefusals(t *testing.T) {
	v := loadVectors(t)
	header, txs, ids := v.block100000(t)
	_, branch := merkleBranch(ids, 2)
	_, coinbaseBranch := merkleBranch(ids, 0)
	valid := TxInclusion{Tx: txs[2], Index: 2, Branch: branch, Coinbase: txs[0], CoinbaseBranch: coinbaseBranch}
	if _, err := VerifyTxInclusion(header.MerkleRoot, valid); err != nil {
		t.Fatal(err)
	}
	witnessMarker := slices.Clone(txs[0])
	witnessMarker[4] = 0
	for name, tc := range map[string]struct {
		mutate func(*TxInclusion)
		want   error
	}{
		"other index":        {func(p *TxInclusion) { p.Index = 3 }, ErrMerkleProof},
		"index past depth":   {func(p *TxInclusion) { p.Index = 4 }, ErrMerkleProof},
		"index 0":            {func(p *TxInclusion) { p.Index, p.Branch = 0, coinbaseBranch }, ErrMerkleProof},
		"deeper branch":      {func(p *TxInclusion) { p.Branch = append(slices.Clone(p.Branch), ids[0]) }, ErrMerkleProof},
		"shallower branch":   {func(p *TxInclusion) { p.Branch = p.Branch[:1] }, ErrMerkleProof},
		"64-byte tx":         {func(p *TxInclusion) { p.Tx = make([]byte, 64) }, ErrAmbiguousTransaction},
		"64-byte coinbase":   {func(p *TxInclusion) { p.Coinbase = make([]byte, 64) }, ErrAmbiguousTransaction},
		"non-coinbase first": {func(p *TxInclusion) { p.Coinbase = txs[1] }, ErrMerkleProof},
		"witness marker":     {func(p *TxInclusion) { p.Coinbase = witnessMarker }, ErrMerkleProof},
		"excessive depth": {func(p *TxInclusion) {
			p.Branch, p.CoinbaseBranch = make([]Hash, MaxMerkleDepth+1), make([]Hash, MaxMerkleDepth+1)
		}, ErrMerkleProof},
	} {
		p := valid
		tc.mutate(&p)
		if _, err := VerifyTxInclusion(header.MerkleRoot, p); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
	if _, err := VerifyTxInclusion(Hash{}, valid); !errors.Is(err, ErrMerkleProof) {
		t.Errorf("other root: got %v, want ErrMerkleProof", err)
	}
}

// Only position 0 of a block holds a coinbase. A second coinbase at a later
// position of a well-formed tree is refused.
func TestTxInclusionRefusesCoinbaseAfterIndexZero(t *testing.T) {
	coinbase := func(tag byte) []byte {
		return encode(&Transaction{
			Version: 1,
			Inputs: []TxIn{{PreviousOutput: OutPoint{Index: 0xffffffff},
				SignatureScript: []byte{0x01, tag}, Sequence: 0xffffffff}},
			Outputs: []TxOut{{Value: 50, PkScript: []byte{0x51}}},
		}, false)
	}
	first, spend := coinbase(1), encode(validSpend(), false)
	for name, tc := range map[string]struct {
		second []byte
		want   error
	}{
		"spend at index 1":    {spend, nil},
		"coinbase at index 1": {coinbase(2), ErrMerkleProof},
	} {
		ids := []Hash{TxID(first), TxID(tc.second)}
		root, branch := merkleBranch(ids, 1)
		_, coinbaseBranch := merkleBranch(ids, 0)
		_, err := VerifyTxInclusion(root, TxInclusion{
			Tx: tc.second, Index: 1, Branch: branch, Coinbase: first, CoinbaseBranch: coinbaseBranch,
		})
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
}

// An inner node's two children serialize to 64 bytes that hash to the node
// itself. The coinbase-fixed depth and the 64-byte refusal each reject them.
func TestTxInclusionRefusesInnerNodeAsTransaction(t *testing.T) {
	v := loadVectors(t)
	header, txs, ids := v.block100000(t)
	_, coinbaseBranch := merkleBranch(ids, 0)
	_, realBranch := merkleBranch(ids, 2)
	left := DoubleSHA256(append(slices.Clone(ids[0][:]), ids[1][:]...))
	children := append(slices.Clone(ids[2][:]), ids[3][:]...)
	if root, _ := merkleBranch([]Hash{left, TxID(children)}, 1); root != header.MerkleRoot {
		t.Fatal("the 64 children bytes must hash to the inner node")
	}
	shallow := TxInclusion{Tx: children, Index: 1, Branch: []Hash{left}, Coinbase: txs[0], CoinbaseBranch: coinbaseBranch}
	if _, err := VerifyTxInclusion(header.MerkleRoot, shallow); !errors.Is(err, ErrMerkleProof) {
		t.Errorf("shallow branch: got %v, want ErrMerkleProof", err)
	}
	sameDepth := shallow
	sameDepth.Index, sameDepth.Branch = 3, realBranch
	if _, err := VerifyTxInclusion(header.MerkleRoot, sameDepth); !errors.Is(err, ErrAmbiguousTransaction) {
		t.Errorf("same depth: got %v, want ErrAmbiguousTransaction", err)
	}
}

// A level with an odd number of nodes repeats its last node. The duplicate
// reaches the same root from a position past the last transaction.
func TestBranchRootRefusesDuplicatedRightSubtree(t *testing.T) {
	leaves := []Hash{DoubleSHA256([]byte("a")), DoubleSHA256([]byte("b")), DoubleSHA256([]byte("c"))}
	root, branch := merkleBranch(leaves, 2)
	if got, err := branchRoot(leaves[2], 2, branch); err != nil || got != root {
		t.Fatalf("last real position: %s, %v", got, err)
	}
	if _, err := branchRoot(leaves[2], 3, branch); !errors.Is(err, ErrMerkleProof) {
		t.Errorf("duplicate position: got %v, want ErrMerkleProof", err)
	}
	five := append(slices.Clone(leaves), DoubleSHA256([]byte("d")), DoubleSHA256([]byte("e")))
	root, branch = merkleBranch(five, 4)
	if got, err := branchRoot(five[4], 4, branch); err != nil || got != root {
		t.Fatalf("five leaves, last position: %s, %v", got, err)
	}
	if _, err := branchRoot(five[4], 5, branch); !errors.Is(err, ErrMerkleProof) {
		t.Errorf("five leaves, duplicate position: got %v, want ErrMerkleProof", err)
	}
}
