package app

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/inconshreveable/log15"
	"github.com/zenon-network/go-zenon/common/types"
)

const openingTraceCapacity = 4
const selectedOpeningHeight = 3

type openingTraceRange struct {
	first, last, opening                types.HashHeight
	reason                              string
	waiting, acquired, released, inPool bool
}

type openingTrace struct {
	mu       sync.Mutex
	start    time.Time
	out      io.Writer
	ranges   [openingTraceCapacity]openingTraceRange
	used     int
	overflow bool
	holder   string

	pointsStarted bool
	pointsEnded   bool
}

func attachSPVOpeningTrace() {
	root := log15.Root()
	root.SetHandler(withSPVOpeningTrace(root.GetHandler(), os.Getenv("ZNND_ROLE"),
		os.Getenv("ZNND_SPV_OPENING_TRACE"), os.Stderr))
}

func withSPVOpeningTrace(original log15.Handler, role, enabled string, out io.Writer) log15.Handler {
	if role != "rpc" || enabled != "1" {
		return original
	}
	trace := &openingTrace{start: time.Now(), out: out}
	return log15.MultiHandler(original, log15.FuncHandler(trace.observe))
}

func (t *openingTrace) observe(r *log15.Record) error {
	c := r.Ctx
	switch r.Msg {
	case "start inserting chain":
		if r.Lvl != log15.LvlInfo || len(c) != 8 || c[0] != "module" || c[1] != "handler" ||
			c[2] != "num-momentums" || c[4] != "start-identifier" || c[6] != "end-identifier" {
			return nil
		}
		first, firstOK := c[5].(types.HashHeight)
		last, lastOK := c[7].(types.HashHeight)
		count, countOK := c[3].(int)
		if firstOK && lastOK && countOK && first.Height != 0 && first.Height <= last.Height &&
			count > 0 && uint64(count) == last.Height-first.Height+1 &&
			!first.Hash.IsZero() && !last.Hash.IsZero() &&
			(first.Height != last.Height || first == last) {
			t.recordRange(first, last)
		}
	case "waiting", "acquired", "released":
		if r.Lvl == log15.LvlDebug && len(c) == 6 && c[0] == "module" && c[1] == "chain" &&
			c[2] == "submodule" && c[3] == "chain-insert-mutex" && c[4] == "reason" {
			if reason, ok := c[5].(string); ok {
				t.recordLock(reason, r.Msg)
			}
		}
	case "spv h2 points started", "spv h2 points completed", "spv h2 points incomplete":
		if r.Lvl == log15.LvlDebug && len(c) == 4 && c[0] == "module" && c[1] == "consensus" &&
			c[2] == "submodule" && c[3] == "points" {
			t.recordPoints(r.Msg)
		}
	case "inserting new momentum":
		if r.Lvl == log15.LvlInfo && len(c) == 6 && c[0] == "module" && c[1] == "chain" &&
			c[2] == "submodule" && c[3] == "momentum-pool" && c[4] == "identifier" {
			if id, ok := c[5].(types.HashHeight); ok && id.Height == selectedOpeningHeight {
				t.recordPool(id)
			}
		}
	}
	return nil
}

func (t *openingTrace) recordRange(first, last types.HashHeight) {
	if first.Height > selectedOpeningHeight || last.Height < selectedOpeningHeight {
		return
	}
	// Only an endpoint identifies the exact candidate at H3. Interior
	// ranges can report lock progress without attributing a pool entry.
	var selected types.HashHeight
	switch {
	case first.Height == selectedOpeningHeight:
		selected = first
	case last.Height == selectedOpeningHeight:
		selected = last
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	for i := 0; i < t.used; i++ {
		if t.ranges[i].first == first && t.ranges[i].last == last && !t.ranges[i].released {
			return
		}
	}
	if t.used == len(t.ranges) {
		if !t.overflow {
			t.overflow = true
			t.emit("additional_range_omitted", 0)
		}
		return
	}
	t.ranges[t.used] = openingTraceRange{first: first, last: last, opening: selected,
		reason: fmt.Sprintf("Insert momentums in chain-bridge. Start-identifier:%v End-identifier:%v", first, last)}
	t.used++
	t.emit("bridge_range", t.used)
}

// Acquire and release events bracket a single insertion mutex on the pinned
// node. The release record precedes Unlock, so an empty class means that no
// holder was observed when the wait was logged.
func (t *openingTrace) recordLock(reason, phase string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch phase {
	case "acquired":
		t.holder = openingLockHolderClass(reason)
	case "released":
		t.holder = ""
	}
	for i := 0; i < t.used; i++ {
		row := &t.ranges[i]
		if row.reason != reason || row.released {
			continue
		}
		switch phase {
		case "waiting":
			if !row.waiting {
				row.waiting = true
				t.emitWait(i + 1)
			}
		case "acquired":
			if row.waiting && !row.acquired {
				row.acquired = true
				t.emit("bridge_lock_acquired", i+1)
			}
		case "released":
			if row.acquired {
				row.released = true
			}
		}
		return
	}
}

func (t *openingTrace) recordPoints(message string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch message {
	case "spv h2 points started":
		if !t.pointsStarted {
			t.pointsStarted = true
			t.emit("h2_points_started", 0)
		}
	case "spv h2 points completed", "spv h2 points incomplete":
		if t.pointsStarted && !t.pointsEnded {
			t.pointsEnded = true
			if message == "spv h2 points completed" {
				t.emit("h2_points_completed", 0)
			} else {
				t.emit("h2_points_incomplete", 0)
			}
		}
	}
}

func (t *openingTrace) recordPool(id types.HashHeight) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := 0; i < t.used; i++ {
		row := &t.ranges[i]
		if row.opening == id && row.acquired && !row.released && !row.inPool {
			row.inPool = true
			t.emit("h3_pool_entry", i+1)
		}
	}
}

func openingLockHolderClass(reason string) string {
	switch {
	case reason == "state-tree background build":
		return "state_tree_build"
	case reason == "add genesis momentum":
		return "genesis"
	case reason == "momentum-generator" || reason == "contract-generator":
		return "generation"
	case strings.HasPrefix(reason, "zenon - create momentum ") ||
		strings.HasPrefix(reason, "zenon - create account-block "):
		return "local_insert"
	case strings.HasPrefix(reason, "Insert blocks in chain-bridge. Len:"):
		return "bridge_accounts"
	case strings.HasPrefix(reason, "Insert momentums in chain-bridge. Start-identifier:"):
		return "bridge_momentums"
	default:
		return "other"
	}
}

func (t *openingTrace) emitWait(slot int) {
	holder := t.holder
	if holder == "" {
		holder = "unobserved"
	}
	_, _ = fmt.Fprintf(t.out, "SPV_OPENING_TRACE {\"format\":\"spv-opening-trace/v3\",\"phase\":\"bridge_lock_waiting\",\"slot\":%d,\"elapsed_ns\":%d,\"holder\":\"%s\"}\n",
		slot, time.Since(t.start).Nanoseconds(), holder)
}

// Only constant labels, slot numbers, and local elapsed times leave the
// process. A diagnostic sink failure must not change the node log result.
func (t *openingTrace) emit(phase string, slot int) {
	_, _ = fmt.Fprintf(t.out, "SPV_OPENING_TRACE {\"format\":\"spv-opening-trace/v3\",\"phase\":\"%s\",\"slot\":%d,\"elapsed_ns\":%d}\n",
		phase, slot, time.Since(t.start).Nanoseconds())
}
