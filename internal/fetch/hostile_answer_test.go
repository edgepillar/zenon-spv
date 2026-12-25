// SPDX-License-Identifier: MIT

package fetch

import (
	"errors"
	"runtime"
	"strings"
	"testing"
)

// allocated returns the bytes that f takes from the heap.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// A node can send an address of many megabytes. Quoted in an error that others wrap, it once
// took more than 50 times its size.
func TestLongTextsOfANodeAreNotCopied(t *testing.T) {
	const size = 8 << 20
	long := strings.Repeat("\x7f", size) + "1qqqqqqqq" // a quoted text shows this byte as \x7f
	content := []rpcAccountHdr{{Address: long, Hash: strings.Repeat("0", 64), Height: 1}}
	block := queryAccountBlock(t, 1, zeroQueryAddress)
	sender, recipient, token := block, block, block
	sender.Address, recipient.ToAddress, token.TokenStandard = long, long, long
	for name, convert := range map[string]func() error{
		"content":        func() error { _, err := decodeAccountHeaders(content); return err },
		"content hash":   func() error { _, err := contentHashOf(content); return err },
		"sender":         func() error { _, err := convertAndVerifyAccountBlock(sender); return err },
		"recipient":      func() error { _, err := convertAndVerifyAccountBlock(recipient); return err },
		"token standard": func() error { _, err := convertAndVerifyAccountBlock(token); return err },
	} {
		var err error
		if used := allocated(func() { err = convert() }); used > size/8 {
			t.Errorf("%s: an address of %d bytes takes %d more", name, size, used)
		}
		if err == nil || len(err.Error()) > 1000 {
			t.Errorf("%s: %.200v", name, err)
		}
	}
}

// Each member of the outer object costs time, and nothing can cancel this.
func TestAnswerWithManyMembersIsRefused(t *testing.T) {
	answer := func(others int) []byte {
		return []byte(`{"jsonrpc":"2.0","id":1,"result":7` + strings.Repeat(`,"":1`, others) + `}`)
	}
	if r, err := decodeRPCResponse(answer(maxRPCMembers-3), 1); err != nil || string(r.Result) != "7" {
		t.Errorf("%d members: %s %v", maxRPCMembers, r.Result, err)
	}
	// A million members would take 16 MB without the limit. The race detector needs 2 MB.
	for _, others := range []int{maxRPCMembers - 2, 1_000_000} {
		raw := answer(others)
		var err error
		if used := allocated(func() { _, err = decodeRPCResponse(raw, 1) }); !errors.Is(err, ErrInvalidRPCResponse) || used > 8<<20 {
			t.Errorf("%d members: %v, %d bytes", others+3, err, used)
		}
	}
}
