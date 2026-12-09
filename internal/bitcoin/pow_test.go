// SPDX-License-Identifier: MIT

package bitcoin

import (
	"errors"
	"math"
	"math/big"
	"strings"
	"testing"
)

// Vectors from Bitcoin Core src/test/arith_uint256_tests.cpp (bignum_SetCompact).
func TestCompactMatchesBitcoinCore(t *testing.T) {
	for _, tc := range []struct {
		bits               uint32
		value              string
		negative, overflow bool
		compact            uint32
	}{
		{0x00000000, "0", false, false, 0x00000000},
		{0x00123456, "0", false, false, 0x00000000},
		{0x01003456, "0", false, false, 0x00000000},
		{0x02000056, "0", false, false, 0x00000000},
		{0x03000000, "0", false, false, 0x00000000},
		{0x04000000, "0", false, false, 0x00000000},
		{0x00923456, "0", false, false, 0x00000000},
		{0x01803456, "0", false, false, 0x00000000},
		{0x02800056, "0", false, false, 0x00000000},
		{0x03800000, "0", false, false, 0x00000000},
		{0x04800000, "0", false, false, 0x00000000},
		{0x01123456, "12", false, false, 0x01120000},
		{0x01fedcba, "7e", true, false, 0x01fe0000},
		{0x02123456, "1234", false, false, 0x02123400},
		{0x03123456, "123456", false, false, 0x03123456},
		{0x04123456, "12345600", false, false, 0x04123456},
		{0x04923456, "12345600", true, false, 0x04923456},
		{0x05009234, "92340000", false, false, 0x05009234},
		{0x20123456, "123456" + strings.Repeat("0", 58), false, false, 0x20123456},
	} {
		target, negative, overflow := decodeCompact(tc.bits)
		want, _ := new(big.Int).SetString(tc.value, 16)
		if target.Cmp(want) != 0 || negative != tc.negative || overflow != tc.overflow {
			t.Errorf("decode 0x%08x = %x, %v, %v", tc.bits, target, negative, overflow)
		}
		// Bitcoin Core's GetCompact(true) adds the sign bit to the magnitude.
		if got := encodeCompact(target); got != tc.compact&^0x00800000 {
			t.Errorf("encode %x = 0x%08x, want 0x%08x", target, got, tc.compact&^0x00800000)
		}
	}
	if _, _, overflow := decodeCompact(0xff123456); !overflow {
		t.Error("0xff123456 must overflow")
	}
	if got := encodeCompact(big.NewInt(0x80)); got != 0x02008000 {
		t.Errorf("encode 0x80 = 0x%08x, want 0x02008000", got)
	}
}

func TestCompactToTargetRefusals(t *testing.T) {
	p := MainNet()
	for _, bits := range []uint32{0x00000000, 0x01fedcba, 0xff123456, 0x1d01ffff} {
		if _, err := p.CompactToTarget(bits); !errors.Is(err, ErrCompactTarget) {
			t.Errorf("0x%08x: got %v, want ErrCompactTarget", bits, err)
		}
	}
	limit, err := p.CompactToTarget(0x1d00ffff)
	if err != nil || encodeCompact(limit) != 0x1d00ffff {
		t.Errorf("0x1d00ffff: %x, %v", limit, err)
	}
}

// Vectors from Bitcoin Core src/test/pow_tests.cpp.
func TestNextWorkRequiredMatchesBitcoinCore(t *testing.T) {
	for _, tc := range []struct {
		name                string
		lastBits            uint32
		lastTime, firstTime int64
		want                uint32
	}{
		{"get_next_work", 0x1d00ffff, 1262152739, 1261130161, 0x1d00d86a},
		{"get_next_work_pow_limit", 0x1d00ffff, 1233061996, 1231006505, 0x1d00ffff},
		{"get_next_work_lower_limit_actual", 0x1c05a3f4, 1279297671, 1279008237, 0x1c0168fd},
		{"get_next_work_upper_limit_actual", 0x1c387f6f, 1269211443, 1263163443, 0x1d00e1fd},
	} {
		got, err := MainNet().NextWorkRequired(tc.lastBits, tc.lastTime, tc.firstTime)
		if err != nil || got != tc.want {
			t.Errorf("%s = 0x%08x, %v; want 0x%08x", tc.name, got, err, tc.want)
		}
	}
}

func TestBlockWorkMatchesGenesisChainwork(t *testing.T) {
	got, err := MainNet().BlockWork(0x1d00ffff)
	if err != nil || got.Cmp(big.NewInt(0x100010001)) != 0 {
		t.Errorf("BlockWork(0x1d00ffff) = %x, %v; want 100010001", got, err)
	}
}

func TestCheckProofOfWork(t *testing.T) {
	v := loadVectors(t)
	p := MainNet()
	genesis := v.header(t, 0)
	hash := genesis.BlockHash()
	if err := p.CheckProofOfWork(hash, genesis.Bits); err != nil {
		t.Fatal(err)
	}
	if err := p.CheckProofOfWork(hash, 0x1b00ffff); !errors.Is(err, ErrProofOfWork) {
		t.Errorf("tighter target: got %v, want ErrProofOfWork", err)
	}
	if err := p.CheckProofOfWork(hash, 0x1d01ffff); !errors.Is(err, ErrCompactTarget) {
		t.Errorf("above limit: got %v, want ErrCompactTarget", err)
	}
}

func TestMinimumVersionFollowsBuriedDeployments(t *testing.T) {
	for _, tc := range []struct {
		height uint32
		want   int32
	}{
		{227930, math.MinInt32}, {227931, 2}, {363724, 2}, {363725, 3},
		{388380, 3}, {388381, 4}, {907200, 4},
	} {
		if got := MainNet().MinimumVersion(tc.height); got != tc.want {
			t.Errorf("MinimumVersion(%d) = %d, want %d", tc.height, got, tc.want)
		}
	}
}
