// SPDX-License-Identifier: MIT

package bitcoin

import (
	"encoding/binary"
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
// are non-witness serializations. Branch and CoinbaseBranch list sibling
// hashes from the leaf level upward. The coinbase branch fixes the tree
// depth, since every leaf of a Bitcoin Merkle tree has the same depth.
type TxInclusion struct {
	Tx             []byte
	Index          uint32
	Branch         []Hash
	Coinbase       []byte
	CoinbaseBranch []Hash
}

// VerifyTxInclusion checks that the transaction occupies position Index
// under merkleRoot and returns its identifier. It authenticates nothing
// about the header carrying merkleRoot; verify that header separately.
//
// Refusing 64-byte serializations and binding the depth to the coinbase
// closes the inner-node ambiguity (CVE-2017-12842). Refusing a right child
// equal to its left sibling rejects duplicated subtrees (CVE-2012-2459), so
// a proof cannot claim a position past the block's last transaction.
func VerifyTxInclusion(merkleRoot Hash, p TxInclusion) (Hash, error) {
	depth := len(p.CoinbaseBranch)
	switch {
	case depth > MaxMerkleDepth:
		return Hash{}, fmt.Errorf("%w: depth %d exceeds %d", ErrMerkleProof, depth, MaxMerkleDepth)
	case len(p.Branch) != depth:
		return Hash{}, fmt.Errorf("%w: branch depth %d differs from coinbase depth %d", ErrMerkleProof, len(p.Branch), depth)
	case uint64(p.Index) >= uint64(1)<<depth:
		return Hash{}, fmt.Errorf("%w: index %d exceeds depth %d", ErrMerkleProof, p.Index, depth)
	case len(p.Tx) == 64 || len(p.Coinbase) == 64:
		return Hash{}, ErrAmbiguousTransaction
	case !coinbaseShaped(p.Coinbase):
		return Hash{}, fmt.Errorf("%w: coinbase does not spend the null outpoint", ErrMerkleProof)
	}
	coinbase := TxID(p.Coinbase)
	root, err := branchRoot(coinbase, 0, p.CoinbaseBranch)
	if err != nil {
		return Hash{}, err
	}
	if root != merkleRoot {
		return Hash{}, fmt.Errorf("%w: coinbase branch does not reach the root", ErrMerkleProof)
	}
	txid := TxID(p.Tx)
	if p.Index == 0 && txid != coinbase {
		return Hash{}, fmt.Errorf("%w: index 0 is the coinbase", ErrMerkleProof)
	}
	if root, err = branchRoot(txid, p.Index, p.Branch); err != nil {
		return Hash{}, err
	}
	if root != merkleRoot {
		return Hash{}, fmt.Errorf("%w: branch does not reach the root", ErrMerkleProof)
	}
	return txid, nil
}

// coinbaseShaped checks the non-witness prefix of a coinbase: one input that
// spends the null outpoint. A witness serialization starts with a zero
// marker in place of the input count and is refused.
func coinbaseShaped(raw []byte) bool {
	if len(raw) < 41 || raw[4] != 1 {
		return false
	}
	for _, b := range raw[5:37] {
		if b != 0 {
			return false
		}
	}
	return binary.LittleEndian.Uint32(raw[37:41]) == 0xffffffff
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
