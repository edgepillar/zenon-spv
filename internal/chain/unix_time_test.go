package chain

import (
	"encoding/json"
	"math"
	"testing"
	"time"
)

func TestUnixTime(t *testing.T) {
	for seconds, want := range map[uint64]string{
		0:            "1970-01-01T00:00:00Z",
		1637755200:   "2021-11-24T12:00:00Z", // the genesis of mainnet
		253402300799: "9999-12-31T23:59:59Z",
	} {
		got, ok := UnixTime(seconds)
		raw, err := json.Marshal(got)
		if !ok || err != nil || string(raw) != `"`+want+`"` || got.Location() != time.UTC {
			t.Errorf("%d: %s %v %v", seconds, raw, ok, err)
		}
	}
	for _, seconds := range []uint64{253402300800, math.MaxInt64, math.MaxInt64 + 1, math.MaxUint64} {
		if got, ok := UnixTime(seconds); ok || !got.IsZero() {
			t.Errorf("%d: %v %v", seconds, got, ok)
		}
	}
}
