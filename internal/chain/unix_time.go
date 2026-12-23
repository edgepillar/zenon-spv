package chain

import "time"

// maxUnixTime is the last second of the year 9999. Common text formats cannot write a
// later time.
const maxUnixTime = 253402300799

// UnixTime converts the timestamp of a momentum to a time in UTC. ok is false for a time
// after the year 9999, which only a made-up momentum has.
func UnixTime(seconds uint64) (t time.Time, ok bool) {
	if seconds > maxUnixTime {
		return time.Time{}, false
	}
	return time.Unix(int64(seconds), 0).UTC(), true
}
