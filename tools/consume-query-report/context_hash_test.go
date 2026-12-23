package main

import (
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type contextFingerprintVector struct {
	Name         string   `json:"name"`
	Context      settings `json:"context"`
	EncodedInput string   `json:"encoded_input_hex"`
	Expected     string   `json:"expected_fingerprint"`
}

func contextFingerprintVectors(t testing.TB) []contextFingerprintVector {
	t.Helper()
	raw, err := os.ReadFile("testdata/context-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []contextFingerprintVector
	if json.Unmarshal(raw, &vectors) != nil || len(vectors) != 6 {
		t.Fatal("selected context vectors are incomplete")
	}
	for _, vector := range vectors {
		encoded, err := hex.DecodeString(vector.EncodedInput)
		digest := sha3.Sum256(encoded)
		if err != nil || hex.EncodeToString(digest[:]) != vector.Expected || vector.Context.Fingerprint != vector.Expected {
			t.Fatal("complete independent encoded input does not bind the selected fingerprint")
		}
	}
	return vectors
}

func TestConsumerContextFingerprintVectors(t *testing.T) {
	for _, vector := range contextFingerprintVectors(t) {
		t.Run(vector.Name, func(t *testing.T) {
			t.Run("preselected", func(t *testing.T) {
				var decoded settings
				if !decodeExact(encode(t, vector.Context), &decoded) || !validContext(decoded) ||
					settingsFingerprint(decoded) != vector.Expected || previousContextFingerprint(decoded) != vector.Expected {
					t.Fatal("context hash disagrees with the independently selected complete message")
				}
			})
			t.Run("stale_anchor_pin", func(t *testing.T) {
				changed := vector.Context
				changed.Anchor.Hash = strings.Repeat("b", 64)
				if validContext(changed) {
					t.Fatal("changed anchor retained the selected fingerprint")
				}
			})
			t.Run("stale_schedule_pin", func(t *testing.T) {
				changed := vector.Context
				hash := strings.Repeat("c", 64)
				changed.Producer.ScheduleHash = &hash
				if validContext(changed) {
					t.Fatal("changed schedule retained the selected fingerprint")
				}
			})
		})
	}
}

// Python calculated both fingerprints, see internal/testdata/verification-context/README.md.
func TestConsumerAcceptsKnownProducerContexts(t *testing.T) {
	raw, err := os.ReadFile("../../internal/testdata/verification-context/v3-known-producers.json")
	if err != nil {
		t.Fatal(err)
	}
	decode := func(raw []byte) (settings, bool) {
		var c settings
		return c, decodeExact(raw, &c)
	}
	valid, ok := decode(raw)
	if !ok || !validContext(valid) {
		t.Fatal("the stored context is refused")
	}
	legacy := valid
	legacy.Policy.RetainHeaders = nil
	legacy.Fingerprint = "38876b53c1a2de1be2dc094489949a1663c91b23c3ceae94cd7e298fbfcb355f"
	if !validContext(legacy) {
		t.Error("the legacy capacity is refused")
	}
	most := func(c settings, minimum int64) settings {
		known := *c.KnownProducers
		known.Minimum, c.KnownProducers = minimum, &known
		c.Fingerprint = settingsFingerprint(c)
		return c
	}
	if !validContext(most(valid, 16)) || !validContext(most(legacy, 3)) {
		t.Error("as many producers as retained headers are refused")
	}
	for name, change := range map[string]func(*settings){
		"schema 2 with them":    func(c *settings) { c.Version = 2 },
		"schema 1 with them":    func(c *settings) { c.Version, c.Policy.RetainHeaders = 1, nil },
		"schema 3 without them": func(c *settings) { c.KnownProducers = nil },
		"schema 4":              func(c *settings) { c.Version, c.KnownProducers = 4, nil },
		"schema 4 with them":    func(c *settings) { c.Version = 4 },
		"schema 0":              func(c *settings) { c.Version, c.KnownProducers = 0, nil },
		"no minimum":            func(c *settings) { c.KnownProducers.Minimum = 0 },
		"above the capacity":    func(c *settings) { c.KnownProducers.Minimum = 17 },
		"above the default":     func(c *settings) { c.Policy.RetainHeaders, c.KnownProducers.Minimum = nil, 4 },
		"another minimum":       func(c *settings) { c.KnownProducers.Minimum++ },
		"no list":               func(c *settings) { c.KnownProducers.ScheduleHash = strings.Repeat("0", 64) },
		"another list":          func(c *settings) { c.KnownProducers.ScheduleHash = strings.Repeat("d", 64) },
		"a mistyped list":       func(c *settings) { c.KnownProducers.ScheduleHash = strings.Repeat("D", 64) },
		"no capacity":           func(c *settings) { *c.Policy.RetainHeaders = 0 },
	} {
		c, _ := decode(raw)
		change(&c)
		if validContext(c) {
			t.Errorf("%s: accepted with the stored fingerprint", name)
		}
		// A fingerprint that fits the changed settings does not repair their form.
		c.Fingerprint = settingsFingerprint(c)
		if formOnly := name == "another minimum" || name == "another list"; validContext(c) != formOnly {
			t.Errorf("%s: accepted %v with its own fingerprint", name, !formOnly)
		}
	}
}

var consumerContextFingerprintSink string

// Digest-function observations only. Fixtures, JSON decoding, file/process
// work and validation are outside the timed loop. Both implementations must
// match a preselected Python SHA3-256 digest on every measured operation.
func BenchmarkConsumerContextFingerprint(b *testing.B) {
	for _, vector := range contextFingerprintVectors(b) {
		input, err := hex.DecodeString(vector.EncodedInput)
		if err != nil {
			b.Fatal(err)
		}
		for _, mode := range []string{"previous", "streamed"} {
			hash := previousContextFingerprint
			if mode == "streamed" {
				hash = settingsFingerprint
			}
			b.Run(vector.Name+"/"+mode, func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(input)))
				for b.Loop() {
					actual := hash(vector.Context)
					if actual != vector.Expected {
						b.Fatal("measured context hash changed its selected digest")
					}
					consumerContextFingerprintSink = actual
				}
			})
		}
	}
}

// The complete previous function body is copied unchanged from the selected
// base source. It is a benchmark reference, not a shared production encoder.
func previousContextFingerprint(c settings) string {
	domain := "zenon-spv/verification-context/v1\x00"
	if c.Version == 2 {
		domain = "zenon-spv/verification-context/v2\x00"
	}
	raw := []byte(domain)
	u64 := func(v uint64) { raw = binary.BigEndian.AppendUint64(raw, v) }
	text := func(v string) { u64(uint64(len(v))); raw = append(raw, v...) }
	hash := func(v string) { b, _ := hex.DecodeString(v); raw = append(raw, b...) }
	u64(uint64(c.Version))
	u64(c.Anchor.ChainID)
	u64(c.Anchor.Height)
	hash(c.Anchor.Hash)
	u64(c.Policy.W)
	if c.Version == 2 {
		u64(uint64(*c.Policy.RetainHeaders))
	}
	for _, limit := range resourceLimits(c) {
		u64(uint64(limit))
	}
	if c.Profile == nil {
		u64(0)
	} else {
		u64(1)
		u64(uint64(c.Profile.Version))
		u64(c.Profile.ValidThrough)
		u64(c.Profile.V2FromHeight)
	}
	text(c.Producer.Mode)
	text(c.Producer.Source)
	text(c.Producer.Kind)
	if c.Producer.ScheduleHash == nil {
		u64(0)
	} else {
		u64(1)
		hash(*c.Producer.ScheduleHash)
	}
	u64(uint64(len(c.Checkpoints)))
	for _, cp := range c.Checkpoints {
		u64(cp.Height)
		hash(cp.Hash)
	}
	digest := sha3.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
