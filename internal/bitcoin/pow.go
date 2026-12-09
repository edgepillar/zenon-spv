// SPDX-License-Identifier: MIT

package bitcoin

import (
	"errors"
	"fmt"
	"math"
	"math/big"
)

var (
	// ErrCompactTarget classifies negative, zero, overflowing or
	// above-limit difficulty encodings.
	ErrCompactTarget = errors.New("bitcoin: invalid compact target")
	// ErrProofOfWork reports a header hash above its declared target.
	ErrProofOfWork = errors.New("bitcoin: header hash exceeds its target")
)

// Params holds the consensus parameters this package implements. Only
// mainnet is provided. Testnet's minimum-difficulty exception, BIP94 and
// regtest's disabled retargeting are deliberately absent.
type Params struct {
	name           string
	powLimit       *big.Int
	targetTimespan int64
	targetSpacing  int64
	bip34Height    uint32
	bip66Height    uint32
	bip65Height    uint32
}

var mainNet = &Params{
	name:           "mainnet",
	powLimit:       new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 224), big.NewInt(1)),
	targetTimespan: 14 * 24 * 60 * 60,
	targetSpacing:  10 * 60,
	bip34Height:    227931,
	bip66Height:    363725,
	bip65Height:    388381,
}

// MainNet returns the Bitcoin mainnet parameters.
func MainNet() *Params { return mainNet }

// Name identifies the parameter set.
func (p *Params) Name() string { return p.name }

// RetargetInterval is the number of blocks between difficulty adjustments.
func (p *Params) RetargetInterval() uint32 {
	return uint32(p.targetTimespan / p.targetSpacing)
}

// decodeCompact mirrors arith_uint256::SetCompact, including its flags.
func decodeCompact(bits uint32) (target *big.Int, negative, overflow bool) {
	size := bits >> 24
	word := bits & 0x007fffff
	target = new(big.Int)
	if size <= 3 {
		word >>= 8 * (3 - size)
		target.SetUint64(uint64(word))
	} else {
		target.SetUint64(uint64(word))
		target.Lsh(target, uint(8*(size-3)))
	}
	negative = word != 0 && bits&0x00800000 != 0
	overflow = word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32))
	return target, negative, overflow
}

// encodeCompact mirrors arith_uint256::GetCompact for a non-negative value
// below 2^256. It returns the canonical encoding Bitcoin Core produces.
func encodeCompact(target *big.Int) uint32 {
	size := uint32((target.BitLen() + 7) / 8)
	var compact uint32
	if size <= 3 {
		compact = uint32(target.Uint64() << (8 * (3 - size)))
	} else {
		compact = uint32(new(big.Int).Rsh(target, uint(8*(size-3))).Uint64())
	}
	if compact&0x00800000 != 0 {
		compact >>= 8
		size++
	}
	return compact | size<<24
}

// CompactToTarget decodes nBits as Bitcoin Core's CheckProofOfWork does. It
// refuses negative, zero, overflowing and above-limit targets.
func (p *Params) CompactToTarget(bits uint32) (*big.Int, error) {
	target, negative, overflow := decodeCompact(bits)
	switch {
	case negative:
		return nil, fmt.Errorf("%w: 0x%08x is negative", ErrCompactTarget, bits)
	case overflow:
		return nil, fmt.Errorf("%w: 0x%08x overflows 256 bits", ErrCompactTarget, bits)
	case target.Sign() == 0:
		return nil, fmt.Errorf("%w: 0x%08x is zero", ErrCompactTarget, bits)
	case target.Cmp(p.powLimit) > 0:
		return nil, fmt.Errorf("%w: 0x%08x exceeds the %s limit", ErrCompactTarget, bits, p.name)
	}
	return target, nil
}

// hashValue interprets a hash as Bitcoin Core's little-endian uint256.
func hashValue(h Hash) *big.Int {
	var bigEndian [32]byte
	for i := range h {
		bigEndian[i] = h[len(h)-1-i]
	}
	return new(big.Int).SetBytes(bigEndian[:])
}

// CheckProofOfWork mirrors Bitcoin Core's CheckProofOfWork for a header hash
// and its own nBits. It does not check that nBits is the expected value.
func (p *Params) CheckProofOfWork(hash Hash, bits uint32) error {
	target, err := p.CompactToTarget(bits)
	if err != nil {
		return err
	}
	if hashValue(hash).Cmp(target) > 0 {
		return fmt.Errorf("%w: %s", ErrProofOfWork, hash)
	}
	return nil
}

// BlockWork mirrors GetBlockProof: floor(2^256 / (target+1)).
func (p *Params) BlockWork(bits uint32) (*big.Int, error) {
	target, err := p.CompactToTarget(bits)
	if err != nil {
		return nil, err
	}
	work := new(big.Int).Lsh(big.NewInt(1), 256)
	return work.Quo(work, target.Add(target, big.NewInt(1))), nil
}

// NextWorkRequired mirrors CalculateNextWorkRequired for the first block of
// a new interval. lastBits and lastTime describe the final block of the
// previous interval and firstTime its first block.
func (p *Params) NextWorkRequired(lastBits uint32, lastTime, firstTime int64) (uint32, error) {
	target, err := p.CompactToTarget(lastBits)
	if err != nil {
		return 0, err
	}
	timespan := lastTime - firstTime
	timespan = max(timespan, p.targetTimespan/4)
	timespan = min(timespan, p.targetTimespan*4)
	target.Mul(target, big.NewInt(timespan))
	target.Quo(target, big.NewInt(p.targetTimespan))
	if target.Cmp(p.powLimit) > 0 {
		target.Set(p.powLimit)
	}
	return encodeCompact(target), nil
}

// MinimumVersion returns the lowest header version Bitcoin Core accepts at
// height under the BIP34, BIP66 and BIP65 buried deployments.
func (p *Params) MinimumVersion(height uint32) int32 {
	switch {
	case height >= p.bip65Height:
		return 4
	case height >= p.bip66Height:
		return 3
	case height >= p.bip34Height:
		return 2
	}
	return math.MinInt32
}
