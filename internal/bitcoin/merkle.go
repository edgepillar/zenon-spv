// SPDX-License-Identifier: MIT

package bitcoin

import (
	"errors"
	"fmt"
)

// MaxMerkleDepth bounds proof length. A 4,000,000-weight block holds at most
// 16,666 transactions of the 240-weight minimum, which needs depth 15.
const MaxMerkleDepth = 20

var (
	// ErrMerkleProof reports a transaction binding that does not hold.
	ErrMerkleProof = errors.New("bitcoin: invalid merkle proof")
	// ErrAmbiguousTransaction reports a 64-byte serialization, which an
	// SPV proof cannot distinguish from an inner Merkle node.
	ErrAmbiguousTransaction = errors.New("bitcoin: 64-byte transaction is ambiguous with an inner merkle node")
)

// TxID returns the identifier of a non-witness transaction serialization.
func TxID(stripped []byte) Hash { return DoubleSHA256(stripped) }

// TxInclusion binds a transaction to a block's Merkle root. Tx and Coinbase
// are serializations with or without witness data. Branch and
// CoinbaseBranch list sibling hashes in internal byte order from the leaf
// level upward. The coinbase branch fixes the tree depth, since every leaf
// of a Bitcoin Merkle tree has the same depth.
type TxInclusion struct {
	Tx             []byte
	Index          uint32
	Branch         []Hash
	Coinbase       []byte
	CoinbaseBranch []Hash
}

// VerifyTxInclusion checks that the transaction occupies position Index
// under merkleRoot and returns it decoded. Both transactions must pass
// ParseTransaction, the first must be a coinbase, and no other position may
// hold one. It authenticates nothing about the header carrying merkleRoot;
// verify that header separately.
//
// merkleRoot commits to txids, which exclude witness data, so only the
// non-witness transaction is authenticated. The returned transaction carries
// no witness: every input's Witness is empty, HasWitness reports false and
// WTxID equals TxID. A proof may still supply a witness serialization.
// Witness data is bound only by the coinbase's BIP141 commitment, which this
// function does not check.
//
// Refusing 64-byte non-witness serializations and binding the depth to the
// coinbase closes the inner-node ambiguity (CVE-2017-12842). Refusing a right
// child equal to its left sibling rejects duplicated subtrees
// (CVE-2012-2459), so a proof cannot claim a position past the block's last
// transaction.
func VerifyTxInclusion(merkleRoot Hash, p TxInclusion) (*Transaction, error) {
	depth := len(p.CoinbaseBranch)
	switch {
	case depth > MaxMerkleDepth:
		return nil, fmt.Errorf("%w: depth %d exceeds %d", ErrMerkleProof, depth, MaxMerkleDepth)
	case len(p.Branch) != depth:
		return nil, fmt.Errorf("%w: branch depth %d differs from coinbase depth %d", ErrMerkleProof, len(p.Branch), depth)
	case uint64(p.Index) >= uint64(1)<<depth:
		return nil, fmt.Errorf("%w: index %d exceeds depth %d", ErrMerkleProof, p.Index, depth)
	case len(p.Tx) == 64 || len(p.Coinbase) == 64:
		return nil, ErrAmbiguousTransaction
	}
	coinbase, err := ParseTransaction(p.Coinbase)
	if err != nil {
		return nil, fmt.Errorf("%w: coinbase: %w", ErrMerkleProof, err)
	}
	if !coinbase.IsCoinbase() {
		return nil, fmt.Errorf("%w: the first transaction is not a coinbase", ErrMerkleProof)
	}
	tx, err := ParseTransaction(p.Tx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMerkleProof, err)
	}
	if p.Index != 0 && tx.IsCoinbase() {
		return nil, fmt.Errorf("%w: a coinbase can only occupy index 0", ErrMerkleProof)
	}
	if len(coinbase.stripped) == 64 || len(tx.stripped) == 64 {
		return nil, ErrAmbiguousTransaction
	}
	coinbaseID := coinbase.TxID()
	root, err := branchRoot(coinbaseID, 0, p.CoinbaseBranch)
	if err != nil {
		return nil, err
	}
	if root != merkleRoot {
		return nil, fmt.Errorf("%w: coinbase branch does not reach the root", ErrMerkleProof)
	}
	txid := tx.TxID()
	if p.Index == 0 && txid != coinbaseID {
		return nil, fmt.Errorf("%w: index 0 is the coinbase", ErrMerkleProof)
	}
	if root, err = branchRoot(txid, p.Index, p.Branch); err != nil {
		return nil, err
	}
	if root != merkleRoot {
		return nil, fmt.Errorf("%w: branch does not reach the root", ErrMerkleProof)
	}
	return tx.withoutWitness(), nil
}

func branchRoot(leaf Hash, index uint32, branch []Hash) (Hash, error) {
	current := leaf
	var pair [64]byte
	for level, sibling := range branch {
		if index>>uint(level)&1 == 1 {
			if sibling == current {
				return Hash{}, fmt.Errorf("%w: duplicated right subtree at level %d", ErrMerkleProof, level)
			}
			copy(pair[:32], sibling[:])
			copy(pair[32:], current[:])
		} else {
			copy(pair[:32], current[:])
			copy(pair[32:], sibling[:])
		}
		current = DoubleSHA256(pair[:])
	}
	return current, nil
}
