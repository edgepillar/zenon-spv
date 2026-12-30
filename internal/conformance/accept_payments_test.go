// SPDX-License-Identifier: MIT

package conformance_test

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

// shopProgram is the program of docs/accept-payments.md as printed, with other settings and
// one pass instead of its endless loop. Two local nodes list three recorded payments. When
// the programs change, its tests show whether the page still works.
type shopProgram struct {
	t                       *testing.T
	page, python, dir, text string
	nodes                   string // both, separated by a comma
	bins                    map[string]string
	peer                    *delayedCLIPeer
	payments                []map[string]any
	schedule                *verify.ProducerSchedule
}

// The address in the program is the recipient of the recorded payments.
const shopAddress = "z1qxemdeddedxpyllarxxxxxxxxxxxxxxxsy3fmg"

// newShopProgram builds the two programs and prepares a state that ends at 5006. The recorded
// network starts version 2 momentums at 5009, so it needs a profile to go on after 5008.
//
// The tests mostly wait for new processes, and they take half of the time of this package.
// So they run at the same time as each other, after all other tests and all builds.
func newShopProgram(t *testing.T, withProfile bool) *shopProgram {
	t.Helper()
	p := &shopProgram{t: t, page: readPage(t, "accept-payments.md")}
	p.bins, p.python = buildQueryCLIs(t, "zenon-spv", "fetch-bundle"), findPython(t)
	t.Parallel()
	return p.another(t, withProfile)
}

// another prepares a second shop with new files and nodes. It uses the same two programs.
func (first *shopProgram) another(t *testing.T, withProfile bool) *shopProgram {
	t.Helper()
	p := &shopProgram{t: t, page: first.page, dir: t.TempDir(), bins: first.bins, python: first.python}
	c, bundle := delayedInclusionBundle(t)
	opts, schedule := delayedOptions(t, c)
	p.schedule, p.peer = schedule, newDelayedCLIPeer(t, c)

	momentums := map[chain.Hash]uint64{}
	for _, evidence := range bundle.Commitments {
		momentums[evidence.Target.Hash] = evidence.Height
	}
	for _, v := range c.Segments[0].Vectors {
		var row map[string]any
		if err := json.Unmarshal(v.RPC, &row); err != nil {
			t.Fatal(err)
		}
		row["confirmationDetail"] = map[string]any{"momentumHeight": momentums[v.Block.BlockHash]}
		p.payments = append(p.payments, row)
	}
	// The first node leaves out a payment. The second one lists it as received, and names
	// a wrong hash for another payment, which must not count twice.
	wrong := maps.Clone(p.payments[1])
	wrong["hash"] = strings.Repeat("00", 32)
	p.nodes = paymentNode(t, p.peer.url, p.payments[1:], nil, "") + "," + paymentNode(t, p.peer.url, []map[string]any{wrong},
		[]map[string]any{{"blockType": 2}, {"blockType": 3, "pairedAccountBlock": p.payments[0]}}, "")

	writeCLIJSON(t, p.dir, "anchor.json", c.Chain.Anchor)
	writeCLIJSON(t, p.dir, "known-producers.json", schedule)
	seed := bundle
	seed.Headers, seed.Commitments, seed.Segments = bundle.Headers[:6], nil, nil
	settings := []string{"verify-headers", "--genesis-config", filepath.Join(p.dir, "anchor.json"), "--retain-headers", "4096", "--state", filepath.Join(p.dir, "state.json")}
	if withProfile {
		settings = append(settings, "--protocol-profile", writeCLIJSON(t, p.dir, "profile.json", opts.Policy.ProtocolProfile))
	}
	if seeded := runQueryCLI(t, p.bins["zenon-spv"], append(settings, writeCLIJSON(t, p.dir, "seed.json", seed))...); seeded.code != 0 {
		t.Fatalf("seed: %s%s", seeded.stdout, seeded.stderr)
	}

	_, program, found := strings.Cut(p.page, "```python\n")
	program, _, closed := strings.Cut(program, "```\n")
	if !found || !closed {
		t.Fatal("the page has no Python program")
	}
	p.text = program
	p.replace(`SHOP = "z1..."`, `SHOP = "`+shopAddress+`"`)
	p.replace("https://my.hc1node.com:35997,https://node.zenonhub.io:35997", p.nodes)
	if withProfile {
		p.replace(`"--retain-headers", "4096"]`, `"--retain-headers", "4096", "--protocol-profile", "profile.json"]`)
	}
	p.replace(`"--min-known-producers", "10"]`, `"--min-known-producers", "1"]`) // one key signed all recorded momentums
	p.replace("        time.sleep(30)\n", "        break\n")
	p.replace("time.time()", "1700000300") // the recorded momentums are from this hour
	return p
}

func (p *shopProgram) replace(old, replacement string) {
	p.t.Helper()
	if strings.Count(p.text, old) != 1 {
		p.t.Fatalf("the program does not contain %q once", old)
	}
	p.text = strings.Replace(p.text, old, replacement, 1)
}

// withNodes puts other nodes into the program and returns them.
func (p *shopProgram) withNodes(first, second string) string {
	p.t.Helper()
	nodes := first + "," + second
	p.replace(p.nodes, nodes)
	return nodes
}

// shorten makes a new state that holds fewer momentums, and smaller passes.
func (p *shopProgram) shorten(hold, step int) {
	p.t.Helper()
	settings := []string{"--genesis-config", filepath.Join(p.dir, "anchor.json"), "--retain-headers", fmt.Sprint(hold), "--protocol-profile", filepath.Join(p.dir, "profile.json")}
	path := filepath.Join(p.dir, "state.json")
	if err := os.Remove(path); err != nil {
		p.t.Fatal(err)
	}
	if seeded := runQueryCLI(p.t, p.bins["zenon-spv"], append(append([]string{"verify-headers", "--state", path}, settings...), filepath.Join(p.dir, "seed.json"))...); seeded.code != 0 {
		p.t.Fatalf("seed: %s%s", seeded.stdout, seeded.stderr)
	}
	p.replace(`"--retain-headers", "4096"`, fmt.Sprintf(`"--retain-headers", "%d"`, hold))
	p.replace("STEP = 1000 ", fmt.Sprintf("STEP = %d ", step))
}

// start runs the program. Python prints CRLF on Windows. With this encoding, any other
// character that a node sends shows whether the program can print it.
func (p *shopProgram) start() (string, error) {
	p.t.Helper()
	if err := os.WriteFile(filepath.Join(p.dir, "shop.py"), []byte(p.text), 0o600); err != nil {
		p.t.Fatal(err)
	}
	cmd := exec.Command(p.python, "shop.py")
	cmd.Dir = p.dir
	cmd.Env = append(p.environment(), "PYTHONIOENCODING=ascii")
	out, err := cmd.CombinedOutput()
	return strings.ReplaceAll(string(out), "\r\n", "\n"), err
}

// environment has the tested programs in PATH, as the pages ask for.
func (p *shopProgram) environment() []string {
	return append(os.Environ(),
		"PATH="+filepath.Dir(p.bins["zenon-spv"])+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func (p *shopProgram) pass() string {
	p.t.Helper()
	out, err := p.start()
	if err != nil {
		p.t.Fatalf("%v: %s", err, out)
	}
	return out
}

// follow moves the nodes on, and lets a pass add the new momentums to the state at its end.
func (p *shopProgram) follow(frontier uint64) {
	p.t.Helper()
	p.peer.frontier.Store(frontier)
	if out := p.pass(); strings.Contains(out, "paid") {
		p.t.Errorf("a payment counts before the state has its successors: %s", out)
	}
}

func (p *shopProgram) database(statement string) string {
	p.t.Helper()
	cmd := exec.Command(p.python, "-c", "import sqlite3, sys; db = sqlite3.connect('shop.db'); print(*db.execute(sys.argv[1])); db.commit()", statement)
	cmd.Dir = p.dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		p.t.Fatalf("%s: %v: %s", statement, err, out)
	}
	return strings.TrimSpace(string(out))
}

// documentedCommands returns the first shell block of a section. The test is skipped where
// nobody can run it.
func documentedCommands(t *testing.T, name, heading string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the page has commands for a Unix shell")
	}
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(err)
		}
	}
	_, section, _ := strings.Cut(readPage(t, name), "\n## "+heading+"\n")
	section, _, _ = strings.Cut(section, "\n## ")
	_, commands, _ := strings.Cut(section, "```bash\n")
	commands, _, found := strings.Cut(commands, "```\n")
	if !found {
		t.Fatalf("%s has no commands under %q", name, heading)
	}
	return commands
}

// shell runs commands in the folder of the program and stops at the first error.
func (p *shopProgram) shell(commands string) (string, error) {
	p.t.Helper()
	cmd := exec.Command("bash", "-c", "set -e\n"+commands)
	cmd.Dir = p.dir
	cmd.Env = p.environment()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestDocumentedPaymentProgram(t *testing.T) {
	p := newShopProgram(t, true)
	page, dir, payments := p.page, p.dir, p.payments
	replace, pass, database := p.replace, p.pass, p.database

	// The nodes are at 5014, so the state ends at 5008 and no payment is deep enough.
	p.follow(5014)
	if out := pass(); out != "" {
		t.Errorf("too early: %s", out)
	}
	// Now the state ends at 5013. The payments in 5003 and 5007 count, the one in 5011 does not.
	p.follow(5019)
	out := pass()
	for i, amount := range []string{"paid: 1000 ", "paid: 2000 "} {
		if strings.Count(out, amount) != 1 || !strings.Contains(out, payments[i]["hash"].(string)) {
			t.Errorf("payment %d is missing: %s", i+1, out)
		}
	}
	if strings.Count(out, "\n") != 2 {
		t.Errorf("unexpected output: %s", out)
	}
	// The database holds the times of the momentums.
	if rows := database("SELECT momentum, time, amount FROM payments ORDER BY momentum"); rows != "(5003, 1700000020, 1000) (5007, 1700000060, 2000)" {
		t.Errorf("recorded payments: %s", rows)
	}
	// Amounts compare as numbers. As texts, 1000 would be less than 999.
	if rows := database("SELECT momentum FROM payments WHERE amount > 999 ORDER BY momentum"); rows != "(5003,) (5007,)" {
		t.Errorf("payments of more than 999: %s", rows)
	}
	// A new process does not count them again.
	if out := pass(); out != "" {
		t.Errorf("second pass: %s", out)
	}
	// Nodes that stand still give no error. The newest momentum, 5013, is from 1700000120.
	clock := "1700000300"
	for now, minutes := range map[string]string{"1700000121": "", "1700000719": "", "1700000720": "10", "1700007320": "120", "1700000120": "0", "1699999820": "-5"} {
		replace(clock, now)
		clock = now
		want := ""
		if minutes != "" {
			want = "the newest momentum is " + minutes + " minutes old: still catching up, nodes that stand still, or a wrong clock"
		}
		if out := pass(); strings.TrimSpace(out) != want {
			t.Errorf("at %s: %s", now, out)
		}
	}
	replace(clock, "1700000300")
	// A database of the first version of the page has no column for the time.
	database("ALTER TABLE payments RENAME TO newer")
	database("CREATE TABLE payments (hash TEXT PRIMARY KEY, amount INTEGER, momentum INTEGER, data_hash TEXT)")
	database("INSERT INTO payments SELECT hash, amount, momentum, data_hash FROM newer WHERE momentum = 5003")
	if out := pass(); strings.Contains(out, "paid") || !strings.Contains(out, "block 2 of z1qp84wszupnp94ewjlmhk5fhyuzhzd4f4t6fkyy to "+shopAddress+": table payments has no column named time") {
		t.Errorf("older database: %s", out)
	}
	repair := regexp.MustCompile("`python3 -c \"([^\"]+)\"`").FindStringSubmatch(page)
	if repair == nil {
		t.Fatal("the page does not tell how to repair an older database")
	}
	fix := exec.Command(p.python, "-c", repair[1])
	fix.Dir = dir
	if out, err := fix.CombinedOutput(); err != nil {
		t.Fatalf("repair: %v: %s", err, out)
	}
	if out := pass(); strings.Count(out, "paid: ") != 1 || !strings.Contains(out, "paid: 2000 ") {
		t.Errorf("repaired database: %s", out)
	}
	if rows := database("SELECT momentum, time, amount FROM payments ORDER BY momentum"); rows != "(5003, None, 1000) (5007, 1700000060, 2000)" {
		t.Errorf("repaired database: %s", rows)
	}
	// An amount that does not fit into the table must not keep the other payments from counting.
	database("DELETE FROM payments")
	replace(`int(block["amount"])`, `int(block["amount"]) * (2**63 if block["height"] == 1 else 1)`)
	if out := pass(); !strings.Contains(out, "block 1 of z1qp84wszupnp94ewjlmhk5fhyuzhzd4f4t6fkyy to "+shopAddress+": Python int too large to convert to SQLite INTEGER\n") || !strings.Contains(out, "paid: 2000 ") {
		t.Errorf("too large amount: %s", out)
	}
	for _, message := range []string{"too large to convert to SQLite INTEGER", "not counted:"} {
		if !strings.Contains(page, "| `"+message+"` |") {
			t.Errorf("the page does not explain %q", message)
		}
	}
	replace(`int(block["amount"]) * (2**63 if block["height"] == 1 else 1)`, `int(block["amount"])`)
	// The same payments do not count if the shop has another address or token, or if their
	// blocks have another type. The program must say so, because customers mix up tokens.
	const token, otherToken = "zts1znnxxxxxxxxxxxxx9z4ulx", "zts1qsrxxxxxxxxxxxxxmrhjll"
	const other = "z1qzlytaqdahg5t02nz5096frflfv7dm3y7yxmg7"
	for _, change := range [][3]string{{shopAddress, other, "not a payment to " + other}, {token, otherToken, "not counted"}, {"not in (2, 4)", "not in (4, 5)", "not counted"}} {
		if err := os.Remove(filepath.Join(dir, "shop.db")); err != nil {
			t.Fatal(err)
		}
		replace(change[0], change[1])
		out := pass()
		for i, amount := range []string{"1000", "2000"} {
			if !strings.Contains(out, fmt.Sprintf("%s: %s %s by %v to %s in block %v\n", change[2], amount, token, payments[i]["address"], shopAddress, payments[i]["hash"])) {
				t.Errorf("with %s, payment %d: %s", change[1], i+1, out)
			}
		}
		if strings.Count(out, "\n") != 2 {
			t.Errorf("with %s: %s", change[1], out)
		}
		if rows := database("SELECT momentum, amount FROM payments"); rows != "" {
			t.Errorf("with %s: recorded %s", change[1], rows)
		}
		// They count when the setting is right again.
		replace(change[1], change[0])
		if out := pass(); strings.Count(out, "paid: ") != 2 || strings.Count(out, "\n") != 2 {
			t.Errorf("%s corrected: %s", change[1], out)
		}
		if rows := database("SELECT momentum, amount FROM payments ORDER BY momentum"); rows != "(5003, 1000) (5007, 2000)" {
			t.Errorf("%s corrected: recorded %s", change[1], rows)
		}
	}
	// Nor do they count if no known producer supports the momentums, as when the nodes make them up.
	if err := os.Remove(filepath.Join(dir, "shop.db")); err != nil {
		t.Fatal(err)
	}
	entries := slices.Clone(p.schedule.Entries)
	for i := range entries {
		entries[i].ProducingAddr[7] ^= 1
	}
	others, err := verify.NewProducerSchedule(p.schedule.ChainID, p.schedule.Coverage, entries, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	writeCLIJSON(t, dir, "known-producers.json", others)
	if out := pass(); strings.Contains(out, "paid") || !strings.Contains(out, "too few known producers") {
		t.Errorf("unknown producers: %s", out)
	}
	// verify-segment refuses them too, even if the program does not look at the support first.
	replace("        last = min(last, supported)\n", "")
	out = pass()
	for _, payment := range payments[:2] {
		refusal := fmt.Sprintf("block %v of %v to %s: zenon-spv: exit 2: ReasonTooFewKnownProducers\n", payment["height"], payment["address"], shopAddress)
		if strings.Contains(out, "paid") || !strings.Contains(out, refusal) {
			t.Errorf("unknown producers without the first look: %s\nwant %s", out, refusal)
		}
	}
	// The page explains this message too.
	if err := os.Remove(filepath.Join(dir, "known-producers.json")); err != nil {
		t.Fatal(err)
	}
	if out := pass(); strings.TrimSpace(out) != "later: zenon-spv: exit 70: known_producers" {
		t.Errorf("missing list: %s", out)
	}
	const shop = shopAddress
	mistyped := shop
	for _, text := range []string{shop[:len(shop)-1] + "q", shop[:len(shop)-1], shop + "q", "z1b" + shop[3:], "Z" + shop[1:], ""} {
		replace(`"`+mistyped+`"  #`, `"`+text+`"  #`)
		if out, err := p.start(); err == nil || strings.TrimSpace(out) != text+" is mistyped" && text != "" {
			t.Errorf("the address %q gave %v: %s", text, err, out)
		}
		mistyped = text
	}
}

// A payment must not go missing without a word when the lists of the nodes are long.
func TestDocumentedPaymentProgramWithLongLists(t *testing.T) {
	p := newShopProgram(t, true)
	p.follow(5019)
	received := map[string]any{"blockType": 3, "pairedAccountBlock": p.payments[0]}
	// The newest blocks of the shop come first. A node has not confirmed the first of them.
	blocks := func(count int, momentum uint64) []map[string]any {
		list := slices.Repeat([]map[string]any{{"blockType": 2, "confirmationDetail": map[string]any{"momentumHeight": momentum}}}, count)
		if momentum > 5000 {
			list[0] = map[string]any{"blockType": 2, "confirmationDetail": nil}
		}
		return list
	}
	// Hints that are too new to be checked. Only their number matters here.
	waiting := func(count int) []map[string]any {
		row := maps.Clone(p.payments[0])
		row["confirmationDetail"] = map[string]any{"momentumHeight": 5019}
		return slices.Repeat([]map[string]any{row}, count)
	}
	const paid, partial = "paid: 1000 ", " lists only some of the payments\n"
	for _, test := range []struct {
		name            string
		unreceived, own []map[string]any
		paid, partial   bool
	}{
		{"on the last page of waiting payments", append(waiting(498), p.payments[0]), nil, true, false},
		{"beyond the 500 waiting payments", append(waiting(500), p.payments[0]), nil, false, true},
		{"behind an unconfirmed page", nil, append(slices.Repeat(blocks(1, 5010), 50), received), true, false},
		{"on the third page of received payments", nil, append(blocks(120, 5010), received), true, false},
		{"on the last page of received payments", nil, append(blocks(998, 5010), received), true, false},
		{"beyond the 1,000 received payments", nil, append(blocks(1000, 5010), received), false, true},
		{"behind blocks older than the state", nil, append(append(blocks(40, 5010), blocks(960, 4000)...), received), false, false},
		{"received after 500 others waited", append(waiting(500), p.payments[0]), []map[string]any{received}, true, true},
	} {
		if err := os.Remove(filepath.Join(p.dir, "shop.db")); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		p.nodes = p.withNodes(paymentNode(t, p.peer.url, test.unreceived, test.own, ""), paymentNode(t, p.peer.url, test.unreceived, test.own, ""))
		out, warnings := p.pass(), 0
		if test.partial {
			warnings = 2 // one for each node
		}
		if strings.Contains(out, paid) != test.paid || strings.Count(out, partial) != warnings {
			t.Errorf("a payment %s: %s", test.name, out)
		}
	}
	if !strings.Contains(p.page, "| `lists only some of the payments` |") {
		t.Error("the page does not explain the message")
	}
}

// While the program catches up, the state drops old momentums in every pass. A payment must
// still count when the database or a node works again. Here the state holds 8 momentums, and
// a pass takes 2, so the payment in 5003 is soon at its end.
func TestDocumentedPaymentProgramAfterFailures(t *testing.T) {
	broken := func(method string) func(*shopProgram) {
		return func(p *shopProgram) {
			p.nodes = p.withNodes(paymentNode(t, p.peer.url, p.payments, nil, method), paymentNode(t, p.peer.url, p.payments, nil, method))
		}
	}
	first := newShopProgram(t, true)
	for name, test := range map[string]struct {
		fail, repair func(p *shopProgram)
		message      string
	}{
		"the database": {
			func(p *shopProgram) { p.database("ALTER TABLE payments RENAME COLUMN time TO something") },
			func(p *shopProgram) { p.database("ALTER TABLE payments RENAME COLUMN something TO time") },
			"no column named time", // as with a database of an older page
		},
		"the evidence":         {broken("ledger.getAccountBlocksByHeight"), broken(""), "fetch-bundle: exit 1"},
		"the list of payments": {broken("ledger.getUnreceivedBlocksByAddress"), broken(""), "later: too few nodes give a list of payments"},
	} {
		t.Run(name, func(t *testing.T) {
			p := first.another(t, true)
			p.shorten(8, 2)
			p.follow(5013)
			test.fail(p)
			p.peer.frontier.Store(5019)
			said := ""
			for range 5 {
				said += p.pass()
			}
			if strings.Contains(said, "paid: ") || !strings.Contains(said, test.message) || strings.Contains(said, "older than the state") {
				t.Errorf("while it fails: %s", said)
			}
			test.repair(p)
			out := ""
			for range 5 {
				out += p.pass()
			}
			if rows := p.database("SELECT momentum, amount FROM payments ORDER BY momentum"); rows != "(5003, 1000) (5007, 2000)" {
				t.Errorf("recorded payments: %s\n%s", rows, out)
			}
		})
	}
	if !strings.Contains(readPage(t, "accept-payments.md"), "| `later: the state stays as it is` |") {
		t.Error("the page does not explain the message")
	}
}

// The example address stops the program, so nobody waits for the payments of somebody else.
func TestDocumentedPaymentProgramNeedsAnAddress(t *testing.T) {
	p := newShopProgram(t, true)
	p.replace(`SHOP = "`+shopAddress+`"`, `SHOP = "z1..."`)
	if out, err := p.start(); err == nil || out != "z1... is mistyped\n" {
		t.Errorf("with the example address: %v: %s", err, out)
	}
	// Many owners keep only the output in a file, so the reason for a stop must be there.
	cmd := exec.Command(p.python, "shop.py")
	cmd.Dir = p.dir
	if out, err := cmd.Output(); err == nil || strings.TrimSpace(string(out)) != "z1... is mistyped" {
		t.Errorf("only the output: %v: %s", err, out)
	}
	if !strings.Contains(p.page, "| `is mistyped` |") {
		t.Error("the page does not explain the message")
	}
	p.replace(`SHOP = "z1..."`, `SHOP = "`+shopAddress+`"`)
	// Each of these has a right checksum.
	const token = "zts1znnxxxxxxxxxxxxx9z4ulx"
	for _, wrong := range [][2]string{
		{`SHOP = "` + shopAddress + `"`, token},
		{`SHOP = "` + shopAddress + `"`, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"}, // of another network
		{`TOKEN = "` + token + `"`, shopAddress},
	} {
		name, _, _ := strings.Cut(wrong[0], " ")
		setting := name + ` = "` + wrong[1] + `"`
		p.replace(wrong[0], setting)
		if out, err := p.start(); err == nil || out != wrong[1]+" is mistyped\n" {
			t.Errorf("with %s: %v: %s", setting, err, out)
		}
		p.replace(setting, wrong[0])
	}
	// The page tells these messages apart by their end, because the first reason also appears
	// with more text when a node does not answer.
	for _, missing := range [][3]string{
		{"state.json", "exit 2: ReasonMissingEvidence", "| `later:` with `exit 2: ReasonMissingEvidence` at the end | `state.json` is missing."},
		{"known-producers.json", "exit 70: known_producers", "| `later:` with `exit 70: known_producers` | `known-producers.json` is missing or damaged,"},
		{"anchor.json", "exit 70: genesis", "| `later:` with `exit 70: genesis` | `anchor.json` is missing or damaged."},
	} {
		if err := os.Remove(filepath.Join(p.dir, missing[0])); err != nil {
			t.Fatal(err)
		}
		if out := p.pass(); out != "later: zenon-spv: "+missing[1]+"\n" {
			t.Errorf("without %s: %s", missing[0], out)
		}
		if !strings.Contains(p.page, missing[2]) {
			t.Errorf("the page does not explain the message without %s", missing[0])
		}
	}
	elsewhere := *p // without the programs in PATH
	elsewhere.bins = map[string]string{"zenon-spv": filepath.Join(p.dir, "nothing")}
	if out := elsewhere.pass(); !strings.HasPrefix(out, "later: [Errno 2] ") && !strings.HasPrefix(out, "later: [WinError 2] ") || strings.Count(out, "\n") != 1 {
		t.Errorf("without the programs: %s", out)
	}
	if !strings.Contains(p.page, "| `later: [Errno 2]` or `later: [WinError 2]` | The programs are not in `PATH`,") {
		t.Error("the page does not explain the message without the programs")
	}
	p = p.another(t, true)
	p.follow(5019)
	p.replace("one_pass(db, [SHOP])", "one_pass(db, [])") // only the next step
	closed := httptest.NewServer(nil)
	closed.Close()
	p.nodes = p.withNodes(p.peer.url, closed.URL)
	if out := p.pass(); !strings.HasPrefix(out, "later: zenon-spv: exit 2: ") || strings.HasSuffix(out, "exit 2: ReasonMissingEvidence\n") || !strings.Contains(out, "not enough peers") {
		t.Errorf("with a node that is down: %s", out)
	}
	if !strings.Contains(p.page, "| `later:` with `exit 2` and any other text | A node does not answer,") {
		t.Error("the page does not explain the message of a node that is down")
	}
}

// The owner goes on from a copy on another computer, while the old one has counted more payments.
func TestDocumentedPaymentProgramFromACopy(t *testing.T) {
	p := newShopProgram(t, true)
	_, section, _ := strings.Cut(p.page, "\n## Keep copies and move to another computer\n")
	_, program, _ := strings.Cut(section, "```python\n")
	program, _, found := strings.Cut(program, "```\n")
	if !found || strings.Count(program, `"backup.py"):`) != 1 {
		t.Fatal("the page has no program for copies")
	}
	program = strings.Replace(program, `"backup.py"):`, `"backup.py", "profile.json"):`, 1) // as the page says for a profile
	backup := func(dir, copies string) error {
		if err := os.WriteFile(filepath.Join(dir, "backup.py"), []byte(program), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(p.python, "backup.py", copies)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}
	finished := func(copies string) []string {
		folders, err := filepath.Glob(filepath.Join(copies, "shop-*"))
		if err != nil {
			t.Fatal(err)
		}
		return folders
	}

	// In the wrong folder, and without a database, it fails and leaves nothing that looks like
	// a copy. It must not create an empty database either.
	if err := os.WriteFile(filepath.Join(p.dir, "shop.py"), []byte(p.text), 0o600); err != nil {
		t.Fatal(err)
	}
	for dir, message := range map[string]string{t.TempDir(): "state.json", p.dir: "unable to open database file"} {
		copies := t.TempDir()
		if err := backup(dir, copies); err == nil || !strings.Contains(err.Error(), message) || len(finished(copies)) != 0 {
			t.Errorf("without a shop: %v, %v", err, finished(copies))
		}
		if _, err := os.Stat(filepath.Join(dir, "shop.db")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("a new database: %v", err)
		}
	}
	copies := t.TempDir()
	// Now the state ends at 5010, so only the payment in 5003 counts.
	p.follow(5016)
	if out := p.pass(); strings.Count(out, "\n") != 1 || !strings.Contains(out, "paid: 1000 ") {
		t.Fatalf("before the copy: %s", out)
	}
	if err := backup(p.dir, copies); err != nil {
		t.Fatal(err)
	}
	folders := finished(copies)
	if len(folders) != 1 {
		t.Fatalf("copies: %v", folders)
	}
	p.follow(5019)
	if out := p.pass(); strings.Count(out, "\n") != 1 || !strings.Contains(out, "paid: 2000 ") {
		t.Fatalf("after the copy: %s", out)
	}

	restored := *p
	restored.dir = folders[0]
	older, err := os.ReadFile(filepath.Join(restored.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if out := restored.pass() + restored.pass(); strings.Count(out, "\n") != 1 || !strings.Contains(out, "paid: 2000 ") {
		t.Errorf("from the copy: %s", out)
	}
	const rows = "SELECT * FROM payments ORDER BY momentum"
	if old, now := p.database(rows), restored.database(rows); old != now {
		t.Errorf("the copy has other payments: %s, not %s", now, old)
	}
	// An older state with a newer database counts nothing twice.
	if err := os.WriteFile(filepath.Join(p.dir, "state.json"), older, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := p.pass() + p.pass(); out != "" {
		t.Errorf("an older state: %s", out)
	}
}

// On Windows and macOS, and with Python 3.14 everywhere, a new process reads the file again
// for every list of payments. The address must not come from there, because the owner can
// check several addresses or change the file. The nodes here list the payments for every
// address, so a payment also must not be lost when a node puts it into the wrong list.
func TestDocumentedPaymentProgramWithSeveralAddresses(t *testing.T) {
	const other = "z1qzlytaqdahg5t02nz5096frflfv7dm3y7yxmg7"
	p := newShopProgram(t, true)
	p.replace(`if __name__ == "__main__":`+"\n", `if __name__ == "__main__":`+"\n    multiprocessing.set_start_method(\"spawn\")\n")
	p.replace("random.random()", "0") // the order of the nodes, so that the number of checks is always the same
	var mu sync.Mutex
	var asked []string // the first parameter of each request for a list
	evidence := 0      // the number of requests for the block of a payment
	refuse := 0        // the number of requests for a list of the other address that still fail
	unproven := false  // no node gives evidence before that
	watched := func(upstream string) string {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			var request struct {
				Method string `json:"method"`
				Params []any  `json:"params"`
			}
			_ = json.Unmarshal(body, &request)
			failed := false
			mu.Lock()
			switch request.Method {
			case "ledger.getUnreceivedBlocksByAddress", "ledger.getAccountBlocksByPage":
				asked = append(asked, fmt.Sprint(request.Params[0]))
				if failed = refuse > 0 && request.Params[0] == other; failed {
					refuse--
				}
			case "ledger.getAccountBlocksByHeight":
				evidence++
				failed = unproven && refuse > 0
			}
			mu.Unlock()
			if failed {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			response, err := http.Post(upstream, "application/json", bytes.NewReader(body))
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			defer func() { _ = response.Body.Close() }()
			w.WriteHeader(response.StatusCode)
			_, _ = io.Copy(w, response.Body)
		}))
		t.Cleanup(server.Close)
		return server.URL
	}
	first, second, _ := strings.Cut(p.nodes, ",")
	p.nodes = p.withNodes(watched(first), watched(second))
	p.follow(5019)
	count := func(name string, addresses []string, uncounted, checks int) {
		t.Helper()
		p.database("DELETE FROM payments")
		asked, evidence = nil, 0
		out := p.pass()
		if strings.Count(out, "paid: ") != 2 || strings.Count(out, "not a payment to "+other+": ") != uncounted || strings.Count(out, "\n") != 2+uncounted {
			t.Errorf("%s: %s", name, out)
		}
		if rows := p.database("SELECT momentum, amount FROM payments ORDER BY momentum"); rows != "(5003, 1000) (5007, 2000)" {
			t.Errorf("%s: recorded %s", name, rows)
		}
		var want []string
		for _, address := range addresses {
			want = append(want, address, address, address, address) // two lists of two nodes
		}
		if !slices.Equal(asked, want) {
			t.Errorf("%s: the nodes were asked for %q", name, asked)
		}
		if evidence != checks*2 {
			t.Errorf("%s: %d requests for evidence, want %d", name, evidence, checks*2)
		}
		if out := p.pass(); strings.Contains(out, "paid: ") {
			t.Errorf("%s: a payment counts twice: %s", name, out)
		}
	}

	// The file has another address than the running program. The second node gives the second
	// payment another hash, so the program checks that one twice.
	setting := `SHOP = "` + shopAddress + `"`
	p.replace(setting, setting+` if __name__ == "__main__" else "`+other+`"`)
	count("a changed file", []string{shopAddress}, 0, 3)

	_, loop, _ := strings.Cut(p.page, "\n## Connect a payment with an order\n")
	_, loop, _ = strings.Cut(loop, "in the place of `[SHOP]`:\n\n  ```python\n")
	loop, _, found := strings.Cut(loop, "  ```\n")
	if !found {
		t.Fatal("the page does not show how to check several addresses")
	}
	loop = strings.TrimPrefix(strings.ReplaceAll("\n"+loop, "\n  ", "\n"), "\n") // it is in a list
	p.replace("            one_pass(db, [SHOP])\n", loop)
	list := "open_addresses(db)"
	open := func(addresses ...string) []string {
		p.replace(list, `["`+strings.Join(addresses, `", "`)+`"]`)
		list = `["` + strings.Join(addresses, `", "`) + `"]`
		return addresses
	}
	count("the other address first", open(other, shopAddress), 2, 6)
	count("the other address last", open(shopAddress, other), 1, 4) // the made-up hash
	// The next pass of the same process checks only the made-up hash again, for each address.
	open(other, shopAddress)
	p.replace("one_pass(db, "+list+")", "orders = "+list+"; one_pass(db, orders); one_pass(db, orders)")
	count("two passes", []string{other, shopAddress, other, shopAddress}, 2, 8)

	// One address fails in the first pass. The other one counts all the same, and only the one
	// that is left delays the next step.
	p.replace("        follow()  # only now", "        print(\"step\"); follow()  # only now")
	p.replace("one_pass(db, orders); one_pass", "one_pass(db, orders); print(\"again\"); one_pass")
	twice := func(name string, order, want []string, lines ...string) {
		t.Helper()
		open(order...)
		p.database("DELETE FROM payments")
		asked, refuse = nil, 2
		out := p.pass()
		if !slices.Equal(asked, want) {
			t.Errorf("%s: the nodes were asked for %q", name, asked)
		}
		rest := out
		for _, line := range lines { // in this order
			_, after, found := strings.Cut(rest, line)
			if !found {
				t.Errorf("%s: no %q: %s", name, line, out)
			}
			rest = after
		}
		if strings.Count(out, "paid: ") != 2 || strings.Count(out, "later: ") != 1 || strings.Count(out, "step\n") != 1 || !strings.HasSuffix(out, "\nstep\n") {
			t.Errorf("%s: %s", name, out)
		}
	}
	const failure = "later: too few nodes give a list of payments (" + other + ")\n"
	twice("the first address fails", []string{other, shopAddress},
		[]string{other, other, shopAddress, shopAddress, shopAddress, shopAddress, other, other, other, other},
		failure, "paid: ", "paid: ", "again\n")
	// A payment without evidence is new enough to wait. The next pass must not leave it out.
	unproven = true
	p.replace("STEP = 1000 ", "STEP = 1 ")
	twice("evidence is missing too", []string{shopAddress, other},
		[]string{shopAddress, shopAddress, shopAddress, shopAddress, other, other, shopAddress, shopAddress, shopAddress, shopAddress, other, other, other, other},
		"fetch-bundle: exit 1", failure, "again\n", "paid: ", "paid: ")

	// A wallet can receive the payments that wait, and the list is then complete.
	unproven = false
	p.replace("STEP = 1 ", "STEP = 1000 ")
	p.replace(`complete = not waiting["more"]`, "complete = False")
	twice("a list is incomplete", []string{shopAddress, other},
		[]string{shopAddress, shopAddress, shopAddress, shopAddress, other, other, shopAddress, shopAddress, shopAddress, shopAddress, other, other, other, other},
		"lists only some of the payments\n", failure, "again\n", "lists only some of the payments\n")

	// The owner has kept a part of an older program.
	current := p.text
	p.replace("            orders = ", "            check_payments(db, SHOP)\n            follow()\n            orders = ")
	if out := p.pass(); !strings.HasPrefix(out, "later: check_payments() missing ") || strings.Count(out, "\n") != 1 {
		t.Errorf("with the last lines of an older program: %s", out)
	}
	p.text = current
	p.replace("def check_payments(db, address, first, last):\n", "def check_payments(db, address):\n    first, last = checkable()\n")
	if out := p.pass(); !strings.HasPrefix(out, "later: check_payments() takes 2 ") || strings.Contains(out, "step") || strings.Contains(out, "paid: ") {
		t.Errorf("with the function of an older program: %s", out)
	}
	if !strings.Contains(p.page, "| `later: check_payments()` |") {
		t.Error("the page does not explain the message with a part of an older program")
	}
}

// A service runs the program, and the owner starts it by hand as well. The second one must stop.
// After a crash of the first one, the lock must be free at once.
func TestDocumentedPaymentProgramRunsOnlyOnce(t *testing.T) {
	p := newShopProgram(t, true)
	p.follow(5019)
	single := p.text
	const end = "                pass  # the output goes to a file, and the disk is full\n"
	p.replace(end+"        break\n", end+"        print(\"waiting\", flush=True)\n        sys.stdin.read()\n")
	if err := os.WriteFile(filepath.Join(p.dir, "first.py"), []byte(p.text), 0o600); err != nil {
		t.Fatal(err)
	}
	p.text = single
	first := exec.Command(p.python, "first.py")
	first.Dir, first.Env = p.dir, p.environment()
	if _, err := first.StdinPipe(); err != nil { // open until the end, so that it waits
		t.Fatal(err)
	}
	stdout, err := first.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Process.Kill(); _ = first.Wait() }()
	said := ""
	for lines := bufio.NewScanner(stdout); lines.Scan() && lines.Text() != "waiting"; {
		said += lines.Text() + "\n"
	}
	if strings.Count(said, "paid: ") != 2 {
		t.Fatalf("the first program: %s", said)
	}
	p.database("DELETE FROM payments") // so a second program would have something to do
	if out, err := p.start(); err == nil || strings.Count(out, "\n") != 1 || !strings.HasPrefix(out, "shop.py runs already in this folder") {
		t.Errorf("a second program: %v: %s", err, out)
	}
	if rows := p.database("SELECT * FROM payments"); rows != "" {
		t.Errorf("a second program recorded %s", rows)
	}
	if !strings.Contains(p.page, "\n| `runs already in this folder` |") {
		t.Error("the page does not explain the message")
	}
	if err := first.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = first.Wait()
	if out := p.pass(); strings.Count(out, "paid: ") != 2 {
		t.Errorf("after a crash: %s", out)
	}
	// Without the right to write, a lock would not keep a second program out.
	lock := filepath.Join(p.dir, "shop.lock")
	if err := os.Chmod(lock, 0o400); err != nil {
		t.Fatal(err)
	}
	if file, err := os.OpenFile(lock, os.O_WRONLY, 0); err == nil { // for example as root
		_ = file.Close()
	} else if out, err := p.start(); err == nil || strings.Count(out, "\n") != 1 || !strings.Contains(out, "it cannot write here: ") {
		t.Errorf("a lock that cannot be written: %v: %s", err, out)
	}
	if err := os.Chmod(lock, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The output goes to a file on the same disk as the state, and the disk is full. The program must
// go on, so that it recovers when there is space again.
func TestDocumentedPaymentProgramWithoutSpaceForItsOutput(t *testing.T) {
	p := newShopProgram(t, true)
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = full.Close() }()
	p.follow(5019)
	for range 2 { // one payment in each pass, because printing it fails
		if err := os.WriteFile(filepath.Join(p.dir, "shop.py"), []byte(p.text), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(p.python, "-u", "shop.py")
		cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = p.dir, p.environment(), full, full
		if err := cmd.Run(); err != nil {
			t.Errorf("the program ends: %v", err)
		}
	}
	if rows := p.database("SELECT momentum, amount FROM payments ORDER BY momentum"); rows != "(5003, 1000) (5007, 2000)" {
		t.Errorf("recorded %s", rows)
	}
}

// An owner can put back an older state while the program runs. The program must then check the
// payments that were too old before, although it has already said so.
func TestDocumentedPaymentProgramWithAnOlderState(t *testing.T) {
	p := newShopProgram(t, true)
	p.shorten(8, 8)
	p.nodes = p.withNodes(paymentNode(t, p.peer.url, p.payments, nil, ""), paymentNode(t, p.peer.url, p.payments, nil, ""))
	p.follow(5016)
	older, err := os.ReadFile(filepath.Join(p.dir, "state.json")) // 5003 to 5010
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.dir, "older.json"), older, 0o600); err != nil {
		t.Fatal(err)
	}
	p.peer.frontier.Store(5019) // now the state moves on to 5006 to 5013
	if out := p.pass() + p.pass(); strings.Count(out, "paid: ") != 2 {
		t.Fatalf("before the loss: %s", out)
	}
	p.database("DELETE FROM payments")
	// Another address holds the state all the time. The program must check this one again then.
	p.replace("    found, lists, whole = listed(address, first)\n", "    if address == \"none\":\n        raise RuntimeError(\"no list\")\n    found, lists, whole = listed(address, first)\n")
	const check = "            one_pass(db, [SHOP, \"none\"])\n"
	p.replace("            one_pass(db, [SHOP])\n", check+"            checked.clear()\n"+check+"            import shutil\n            shutil.copyfile(\"older.json\", \"state.json\")\n"+check)
	out := p.pass()
	early := fmt.Sprintf("block %v of %v to %s in momentum 5003 is older than the state, so it is not checked\n", p.payments[0]["height"], p.payments[0]["address"], shopAddress)
	// The first two passes are in any order. The last line is from the state that was put back.
	const held = "later: no list (none)\n"
	_, last, _ := strings.Cut(out, held+"paid: 1000 ")
	if strings.Count(out, early) != 1 || strings.Count(out, "paid: 2000 ") != 1 || strings.Count(out, "\n") != 6 || strings.Count(out, held) != 3 || strings.Count(last, "\n") != 2 {
		t.Errorf("with the older state: %s", out)
	}
}

// Another program reads the database for too long, and the output goes to a full disk. Python 3.9
// leaves the transaction open then, and a payment in it must not look recorded.
func TestDocumentedPaymentProgramWithALockedDatabase(t *testing.T) {
	p := newShopProgram(t, true)
	p.follow(5019)
	p.nodes = p.withNodes(paymentNode(t, p.peer.url, p.payments[:1], nil, ""), paymentNode(t, p.peer.url, p.payments[:1], nil, ""))
	p.replace(`sqlite3.connect("shop.db")`, `sqlite3.connect("shop.db", timeout=0.2)`)
	p.replace("            one_pass(db, [SHOP])\n", `            reader = sqlite3.connect("shop.db", isolation_level=None)
            reader.execute("BEGIN"), reader.execute("SELECT * FROM payments").fetchall()
            def print(*_):
                raise OSError("the disk is full")
            try:
                one_pass(db, [SHOP])
            except OSError:
                reader.execute("ROLLBACK")
            del print
            one_pass(db, [SHOP])
`)
	out := p.pass()
	if rows := p.database("SELECT momentum, amount FROM payments"); rows != "(5003, 1000)" || strings.Count(out, "paid: 1000 ") != 1 || strings.Count(out, "\n") != 1 {
		t.Errorf("recorded %s: %s", rows, out)
	}
}

// Older versions of the page recorded blocks that do not count with the amount 0, and sometimes
// real payments too. The program does not start with such rows. The command of the page removes
// them, so that the program checks them again. Going back to an older program can write new ones,
// so it must be safe to run the command again.
func TestDocumentedPaymentProgramAfterAnUpdate(t *testing.T) {
	_, section, _ := strings.Cut(readPage(t, "accept-payments.md"), "\n## Update to a new version\n")
	if !strings.Contains(readPage(t, "accept-payments.md"), "\n| `rows with the amount 0` |") {
		t.Error("the page does not explain the message")
	}
	command := regexp.MustCompile("(?m)^ +python3 -c \"([^\"]+)\"$").FindStringSubmatch(section)
	if command == nil {
		t.Fatal("the page does not tell how to update shop.db")
	}
	first := newShopProgram(t, true)
	for _, kind := range []string{"INTEGER", "TEXT"} { // the page suggests a text for large amounts
		p := first.another(t, true)
		p.follow(5019)
		p.replace("amount INTEGER", "amount "+kind)
		if kind == "TEXT" {
			p.replace(`(block["hash"], amount, `, `(block["hash"], str(amount), `)
		}
		if out := p.pass(); strings.Count(out, "paid: ") != 2 {
			t.Fatalf("%s: %s", kind, out)
		}
		p.database("UPDATE payments SET amount = 0 WHERE momentum = 5007")
		p.database("UPDATE payments SET amount = -1 WHERE momentum = 5003") // a refund, as the page says
		if out, err := p.start(); err == nil || strings.Count(out, "\n") != 1 || !strings.Contains(out, "rows with the amount 0") {
			t.Errorf("%s: a row with 0: %v: %s", kind, err, out)
		}
		for range 2 {
			update := exec.Command(p.python, "-c", command[1])
			update.Dir = p.dir
			if out, err := update.CombinedOutput(); err != nil {
				t.Fatalf("%s: %v: %s", kind, err, out)
			}
		}
		if out := p.pass(); strings.Count(out, "\n") != 1 || !strings.Contains(out, "paid: 2000 ") {
			t.Errorf("%s: after the update: %s", kind, out)
		}
		if rows := p.database("SELECT momentum, CAST(amount AS INTEGER) FROM payments ORDER BY momentum"); rows != "(5003, -1) (5007, 2000)" {
			t.Errorf("%s: after the update: %s", kind, rows)
		}
	}
}

// A block that the verifier refuses, or that only one node names, must not stop the program.
func TestDocumentedPaymentProgramGoesOnAfterWrongHints(t *testing.T) {
	p := newShopProgram(t, true)
	p.shorten(8, 2)
	invented, misplaced := maps.Clone(p.payments[0]), maps.Clone(p.payments[0])
	invented["height"], invented["hash"] = 77, strings.Repeat("11", 32) // the nodes have no block 77
	misplaced["hash"] = strings.Repeat("22", 32)
	misplaced["confirmationDetail"] = map[string]any{"momentumHeight": 5002}
	// Two of the three nodes are enough, so the one with the invented block cannot stop anything.
	honest := []map[string]any{misplaced, p.payments[1]}
	nodes := paymentNode(t, p.peer.url, []map[string]any{misplaced, invented}, nil, "") + "," + paymentNode(t, p.peer.url, honest, nil, "") + "," + paymentNode(t, p.peer.url, honest, nil, "")
	p.replace(`"`+p.nodes+`"]`, `"`+nodes+`", "--quorum", "2"]`)
	p.peer.frontier.Store(5019)
	out := ""
	for range 6 {
		out += p.pass()
	}
	for _, line := range []string{"block 1 of z1qp84wszupnp94ewjlmhk5fhyuzhzd4f4t6fkyy to " + shopAddress + ": zenon-spv: exit 2: ReasonMissingProof", "block 77 of z1qp84wszupnp94ewjlmhk5fhyuzhzd4f4t6fkyy to " + shopAddress + ": fetch-bundle: exit 1", "paid: 2000 "} {
		if !strings.Contains(out, line) {
			t.Errorf("the output lacks %q: %s", line, out)
		}
	}

	// A node gives a block that is not for the shop the hash of a payment. The payment counts all the same.
	p = p.another(t, true)
	p.follow(5019)
	p.replace(" or not amount:", ` or block["hash"] == "`+p.payments[1]["hash"].(string)+`":`)
	p.replace("random.random()", "0") // the wrong block comes first
	mixed := maps.Clone(p.payments[1])
	mixed["hash"] = p.payments[0]["hash"]
	p.nodes = p.withNodes(paymentNode(t, p.peer.url, []map[string]any{mixed}, nil, ""), paymentNode(t, p.peer.url, p.payments[:1], nil, ""))
	if out := p.pass(); !strings.Contains(out, "not counted: 2000 ") || !strings.Contains(out, "paid: 1000 ") {
		t.Errorf("a wrong block with the hash of a payment: %s", out)
	}
}

// With two nodes, one of them can leave a payment out of its lists and refuse the evidence. Only
// the other one then names the payment. The state must wait, and say so. The same holds when the
// verifier ends without a report, for example because the memory is full.
func TestDocumentedPaymentProgramKeepsAHiddenPayment(t *testing.T) {
	first := newShopProgram(t, true)
	for _, test := range []struct{ name, from, to, evidence string }{
		{"one node hides it", "", "", "ledger.getAccountBlocksByHeight"},
		{"the verifier crashes", "    result = subprocess.run(command, ", "    crash = [sys.executable, \"-c\", \"import os; os._exit(2)\"]\n    result = subprocess.run(crash if command[1] == \"verify-segment\" else command, ", ""},
	} {
		p := first.another(t, true)
		p.shorten(8, 2)
		p.follow(5013)
		named := paymentNode(t, p.peer.url, p.payments, nil, "")
		p.nodes = p.withNodes(named, paymentNode(t, p.peer.url, p.payments[1:], nil, test.evidence))
		if test.from != "" {
			p.replace(test.from, test.to)
		}
		p.peer.frontier.Store(5019)
		out := ""
		for range 4 {
			out = p.pass()
		}
		if !strings.Contains(out, "\nlater: the state stays as it is") || strings.Contains(out, "older than the state") || strings.Contains(out, "paid: ") {
			t.Errorf("%s: %s", test.name, out)
		}
		if test.from != "" {
			p.replace(test.to, test.from)
		}
		p.nodes = p.withNodes(named, paymentNode(t, p.peer.url, p.payments[1:], nil, ""))
		out = ""
		for range 4 {
			out += p.pass()
		}
		if strings.Count(out, "paid: 1000 ") != 1 || strings.Count(out, "paid: 2000 ") != 1 || strings.Contains(out, "later: ") {
			t.Errorf("%s, and then no more: %s", test.name, out)
		}
	}
}

// With a quorum of two, two of four nodes may be down. Then the two that name a payment are
// enough to keep the state while the evidence is missing.
func TestDocumentedPaymentProgramKeepsAPaymentThatAQuorumNames(t *testing.T) {
	p := newShopProgram(t, true)
	p.shorten(8, 2)
	p.follow(5013)
	const evidence = "ledger.getAccountBlocksByHeight"
	named := paymentNode(t, p.peer.url, p.payments, nil, evidence) + "," + paymentNode(t, p.peer.url, p.payments, nil, evidence)
	hidden := paymentNode(t, p.peer.url, nil, nil, evidence) + "," + paymentNode(t, p.peer.url, nil, nil, evidence)
	p.replace(`"`+p.nodes+`"]`, `"`+hidden+","+named+`", "--quorum", "2"]`)
	p.peer.frontier.Store(5019)
	out := ""
	for range 4 {
		out = p.pass()
	}
	if !strings.Contains(out, "\nlater: the state stays as it is") || strings.Contains(out, "older than the state") {
		t.Errorf("two of four nodes name the payments: %s", out)
	}
}

// One of two nodes invents payments. It can stop the shop, as it can by not answering, but the
// program must say so, and neither its time nor its memory may grow without a limit.
func TestDocumentedPaymentProgramWithAFloodFromOneOfTwoNodes(t *testing.T) {
	p := newShopProgram(t, true)
	p.follow(5019)
	var recent, old []map[string]any
	for i := range 6 {
		row := maps.Clone(p.payments[0])
		row["height"], row["hash"] = 77, fmt.Sprintf("%064x", i+1) // the nodes have no block 77
		recent = append(recent, row)
		row = maps.Clone(row)
		row["confirmationDetail"] = map[string]any{"momentumHeight": 4000}
		old = append(old, row)
	}
	honest := paymentNode(t, p.peer.url, p.payments, nil, "")
	p.nodes = p.withNodes(paymentNode(t, p.peer.url, append(recent, p.payments...), nil, ""), honest)
	p.replace("started > 60:", "started > 0:")
	if out := p.pass(); strings.Count(out, "paid: ") != 2 || strings.Count(out, "no time for more payments") != 1 || strings.Contains(out, "block 77") || !strings.Contains(out, "\nlater: the state stays as it is") {
		t.Errorf("invented payments: %s", out)
	}
	p.replace("started > 0:", "started > 60:")
	p.replace("len(older) < 10_000:", "len(older) < 3:")
	p.nodes = p.withNodes(paymentNode(t, p.peer.url, append(old, p.payments...), nil, ""), honest)
	if out := p.pass(); strings.Count(out, "older than the state") != 3 || strings.Count(out, "\n") != 3 {
		t.Errorf("invented old payments: %s", out)
	}
}

// While too few known producers sign, no payment counts, and the state still moves on. The
// program must then name each payment that has become too old.
func TestDocumentedPaymentProgramNamesPaymentsThatGetTooOld(t *testing.T) {
	p := newShopProgram(t, true)
	p.shorten(8, 2)
	p.follow(5013)
	p.nodes = p.withNodes(paymentNode(t, p.peer.url, p.payments[:1], nil, ""), paymentNode(t, p.peer.url, p.payments[:1], nil, ""))
	p.replace(`["known_producers"]["through_height"] or 0`, `["known_producers"]["through_height"] and 0`)
	p.peer.frontier.Store(5019)
	out := ""
	for range 4 {
		out += p.pass()
	}
	if strings.Contains(out, "paid: ") || !strings.Contains(out, " in momentum 5003 is older than the state, so it is not checked\n") {
		t.Errorf("with too few producers: %s", out)
	}
}

// With three nodes and a quorum of two, one bad node must not delay the payments that the
// others name.
func TestDocumentedPaymentProgramWithABadNode(t *testing.T) {
	p := newShopProgram(t, true)
	var invented []map[string]any
	for i := range 15 { // each check takes a moment, and all of them must fit into a minute
		row := maps.Clone(p.payments[0])
		row["height"], row["hash"] = 77, fmt.Sprintf("%064x", i+1) // the nodes have no block 77
		invented = append(invented, row)
	}
	nodes := paymentNode(t, p.peer.url, invented, nil, "") + "," + paymentNode(t, p.peer.url, p.payments, nil, "") + "," + paymentNode(t, p.peer.url, p.payments, nil, "")
	p.replace(`"`+p.nodes+`"]`, `"`+nodes+`", "--quorum", "2"]`)
	p.nodes = nodes
	p.follow(5019)
	out := p.pass()
	if first := strings.Index(out, "block 77"); strings.Count(out, "paid: ") != 2 || first < 0 || strings.LastIndex(out, "paid: ") > first {
		t.Errorf("the invented payments come first: %.600s", out)
	}
	if count := strings.Count(out, "block 77"); count != len(invented) {
		t.Errorf("%d of %d invented payments were checked", count, len(invented))
	}
	// They get only a minute, but the others get all the time that they need.
	p.database("DELETE FROM payments")
	p.replace("started > 60:", "started > 0:")
	out = p.pass()
	if strings.Count(out, "paid: ") != 2 || strings.Contains(out, "block 77") || strings.Count(out, "no time for more payments") != 1 || strings.Contains(out, "later: ") {
		t.Errorf("without time: %.600s", out)
	}
	if !strings.Contains(p.page, "| `no time for more payments` |") {
		t.Error("the page does not explain the message")
	}

	// Only one honest node names the payment. It gets its turn although the time is never enough
	// for all, here for two of four.
	p = p.another(t, true)
	p.follow(5019)
	nodes = paymentNode(t, p.peer.url, invented[:3], nil, "") + "," + paymentNode(t, p.peer.url, p.payments[:1], nil, "") + "," + paymentNode(t, p.peer.url, nil, nil, "")
	p.replace(`"`+p.nodes+`"]`, `"`+nodes+`", "--quorum", "2"]`)
	p.replace("time.monotonic() - started > 60:", "(tries.append(text) or len(tries) > 2):")
	p.replace("done = set()", "tries, done = [], set()")
	p.replace("            one_pass(db, [SHOP])\n", `            for _ in range(30):
                tries.clear()
                one_pass(db, [SHOP])
                if db.execute("SELECT 1 FROM payments").fetchone():
                    break
`)
	if out := p.pass(); strings.Count(out, "paid: 1000 ") != 1 {
		t.Errorf("a payment never gets its turn: %.600s", out)
	}

	// Two of three nodes are enough to keep the state while their evidence is missing.
	p = p.another(t, true)
	p.shorten(8, 2)
	p.follow(5013)
	const evidence = "ledger.getAccountBlocksByHeight"
	nodes = paymentNode(t, p.peer.url, nil, nil, "") + "," + paymentNode(t, p.peer.url, p.payments, nil, evidence) + "," + paymentNode(t, p.peer.url, p.payments, nil, evidence)
	p.replace(`"`+p.nodes+`"]`, `"`+nodes+`", "--quorum", "2"]`)
	p.peer.frontier.Store(5019)
	for range 4 {
		out = p.pass()
	}
	if !strings.Contains(out, "later: the state stays as it is") || strings.Contains(out, "older than the state") {
		t.Errorf("one node leaves the payments out: %s", out)
	}
}

// One of three nodes can send anything. The payments that the others name must count, and the
// output must not contain what the node made up.
func TestDocumentedPaymentProgramWithOddAnswers(t *testing.T) {
	p := newShopProgram(t, true)
	p.follow(5019)
	nodes, honest := p.nodes, paymentNode(t, p.peer.url, p.payments, nil, "")+","+paymentNode(t, p.peer.url, p.payments, nil, "")
	pass := func(bad string) string {
		t.Helper()
		p.database("DELETE FROM payments")
		p.replace(`"`+nodes+`"`, `"`+bad+","+honest+`"`)
		nodes = bad + "," + honest
		return p.pass()
	}
	p.replace(`"`+nodes+`"]`, `"`+nodes+`", "--quorum", "2"]`)
	const address = "z1qp84wszupnp94ewjlmhk5fhyuzhzd4f4t6fkyy"
	for field, values := range map[string][]string{
		"height":             {`1.0`, `null`, `1e400`},
		"hash":               {`null`, `"\ud800"`, `"` + strings.Repeat("a", 64) + `\n"`},
		"address":            {`null`, `"` + address + `\npaid: 100000000 by nobody"`},
		"confirmationDetail": {`null`, `{"momentumHeight":5003.0}`, `{"momentumHeight":"5003"}`},
	} {
		for _, value := range values {
			row := maps.Clone(p.payments[0])
			row[field] = json.RawMessage(value)
			out := pass(paymentNode(t, p.peer.url, []map[string]any{row, p.payments[1]}, nil, ""))
			// 5003 as a text means the same as the number, so it is no error.
			refused := strings.Count(out, "gives no list of payments: ")
			if strings.Count(out, "\npaid: ")+strings.Count(out[:min(len(out), 6)], "paid: ") != 2 || strings.Contains(out, "nobody") || strings.Contains(out, "later: ") ||
				strings.Contains(out, "\x1b") || strings.Count(out, "\n") != 2+refused || refused != 1 && value != `{"momentumHeight":"5003"}` {
				t.Errorf("%s %.80s: %.900s", field, value, out)
			}
		}
	}

	// A node that sends its callers to another address. Neither this program nor the two that
	// it starts may go there.
	var followed atomic.Int32
	inside := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Add(1) }))
	t.Cleanup(inside.Close)
	redirect := httptest.NewServer(http.RedirectHandler(inside.URL, http.StatusFound))
	t.Cleanup(redirect.Close)
	if out := pass(redirect.URL); strings.Count(out, "paid: ") != 2 || strings.Count(out, "gives no list of payments: ") != 1 || followed.Load() != 0 {
		t.Errorf("%d redirects were followed: %s", followed.Load(), out)
	}

	// Errors that contain a character which cannot be printed, or the whole answer.
	for _, answer := range []string{
		"HTTP/1.1 500 \xf0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + strings.Repeat("\xff", 9_000_000),
	} {
		raw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			connection, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = io.WriteString(connection, answer)
			_ = connection.Close()
		}))
		t.Cleanup(raw.Close)
		if out := pass(raw.URL); strings.Count(out, "paid: ") != 2 || strings.Count(out, "gives no list of payments: ") != 1 || len(out) > 2000 {
			t.Errorf("%.20q: %d bytes: %.900s", answer, len(out), out)
		}
	}

	// A node that is slow without an error. Here every list takes longer than the limit.
	p.replace("begun > 30:", "begun > 0:")
	if out := pass(paymentNode(t, p.peer.url, p.payments, nil, "")); len(regexp.MustCompile("(?m)^http[^ ]+ needed [0-9]+ seconds for a list$").FindAllString(out, -1)) != 3 || strings.Count(out, "paid: ") != 2 {
		t.Errorf("slow nodes: %s", out)
	}
	p.replace("begun > 0:", "begun > 30:")

	// An answer that never ends, and an endless list.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"result":`))
		for r.Context().Err() == nil {
			_, _ = w.Write([]byte(" "))
			_ = http.NewResponseController(w).Flush()
			time.Sleep(50 * time.Millisecond)
		}
	}))
	t.Cleanup(slow.Close)
	p.replace("timeout=100)", "timeout=12)") // enough for the honest nodes on a busy machine
	started := time.Now()
	if out := pass(slow.URL); strings.Count(out, "paid: ") != 2 || !strings.Contains(out, "gives no list of payments: TimeoutError()") || time.Since(started) > time.Minute {
		t.Errorf("an endless answer: %s: %s", time.Since(started), out)
	}
	p.replace("timeout=12)", "timeout=100)")
	long := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"result":{"more":false,"list":[` + strings.Repeat(`{},`, 1_000_000) + `{}]}}`))
	}))
	t.Cleanup(long.Close)
	if out := pass(long.URL); strings.Count(out, "paid: ") != 2 || strings.Count(out, "gives no list of payments: ") != 1 || strings.Count(out, "\n") != 3 {
		t.Errorf("a list with a million entries: %.600s", out)
	}

	// Fewer lists than the quorum are not enough to go on.
	p = p.another(t, true)
	p.shorten(8, 2)
	p.follow(5013)
	const waiting = "ledger.getUnreceivedBlocksByAddress"
	nodes = paymentNode(t, p.peer.url, nil, nil, "") + "," + paymentNode(t, p.peer.url, p.payments, nil, waiting) + "," + paymentNode(t, p.peer.url, p.payments, nil, waiting)
	p.replace(`"`+p.nodes+`"]`, `"`+nodes+`", "--quorum", "2"]`)
	p.peer.frontier.Store(5019)
	for range 4 {
		if out := p.pass(); !strings.Contains(out, "later: too few nodes give a list of payments") {
			t.Errorf("only the bad node gives a list: %s", out)
		}
	}
	for _, row := range []string{"| `not a payment to` |", "| `needed … seconds for a list` |", "| `gives no list of payments` |", "| `later: too few nodes give a list` |"} {
		if !strings.Contains(p.page, row) {
			t.Errorf("the page lacks the row %s", row)
		}
	}
}

// When the network starts version 2 momentums, the program stops until its owner follows
// docs/header-versions.md. Payments that were not deep enough before must count after it.
func TestPaymentsCountAfterVersion2Starts(t *testing.T) {
	commands := documentedCommands(t, "header-versions.md", "Continue after a network starts v2")
	p := newShopProgram(t, false)
	p.peer.frontier.Store(5014) // the state ends at 5008, the last momentum of version 1
	if out := p.pass(); out != "" {
		t.Fatalf("before version 2: %s", out)
	}
	p.peer.frontier.Store(5019)
	if out := p.pass(); !strings.HasPrefix(out, "later: ") || !strings.Contains(out, "ReasonProtocolProfileRequired") || strings.Count(out, "\n") != 1 {
		t.Fatalf("version 2 has started: %s", out)
	}

	follow := func(commands string) {
		t.Helper()
		if out, err := p.shell("V2=5009 PEERS=" + p.nodes + "\n" + commands); err != nil {
			t.Fatalf("the commands of the page: %v: %s", err, out)
		}
	}
	follow(commands)
	for _, name := range []string{"ANCHOR", "STATE"} {
		setting := regexp.MustCompile("`(" + name + " = [^`]+)`").FindStringSubmatch(p.page)
		if setting == nil {
			t.Fatalf("the page does not name the new value of %s", name)
		}
		p.text = regexp.MustCompile("(?m)^"+name+" = .*$").ReplaceAllLiteralString(p.text, setting[1])
	}
	out := p.pass() + p.pass() // the new state does not reach the end yet
	if strings.Count(out, "\n") != 2 || strings.Count(out, "paid: 1000 ") != 1 || strings.Count(out, "paid: 2000 ") != 1 {
		t.Errorf("after the switch: %s", out)
	}
	if rows := p.database("SELECT momentum, amount FROM payments ORDER BY momentum"); rows != "(5003, 1000) (5007, 2000)" {
		t.Errorf("recorded payments: %s", rows)
	}
	if out := p.pass(); out != "" {
		t.Errorf("second pass after the switch: %s", out)
	}

	// The profile ends one day. The page says to repeat the commands with the present files
	// as the old ones. Then the new state must still hold the same payments.
	follow(strings.NewReplacer("--state state.json --genesis-config anchor.json",
		"--state state-v2.json --genesis-config anchor-v2.json --protocol-profile activation-v2.json", "-v2.json", "-next.json").Replace(commands))
	p.text = strings.ReplaceAll(p.text, "-v2.json", "-next.json")
	if out := p.pass(); out != "" {
		t.Errorf("with a new profile: %s", out)
	}
	p.database("DELETE FROM payments")
	if out := p.pass(); strings.Count(out, "paid: ") != 2 || strings.Count(out, "\n") != 2 {
		t.Errorf("the state with the new profile does not hold the payments: %s", out)
	}
}

// otherBranch gives the program a state with some of the recorded momentums and then with
// others up to 5008, as when the network has replaced its last momentums.
func (p *shopProgram) otherBranch(recorded int, profile *verify.ProtocolProfile) {
	p.t.Helper()
	c, bundle := delayedInclusionBundle(p.t)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	headers := slices.Clone(bundle.Headers[:8])
	previous := c.Chain.Anchor.HeaderHash
	for i := range headers {
		if h := &headers[i]; i >= recorded {
			h.PreviousHash, h.TimestampUnix = previous, h.TimestampUnix+1
			h.PublicKey, h.ContentHash = key.Public().(ed25519.PublicKey), chain.MomentumContentHash(nil)
			h.HeaderHash = h.ComputeHash()
			h.Signature = ed25519.Sign(key, h.HeaderHash[:])
		}
		previous = headers[i].HeaderHash
	}
	policy := verify.DefaultPolicy()
	policy.RetainHeaders, policy.ProtocolProfile = 4096, profile
	state, err := verify.NewVerifiedState(c.Chain.Anchor, verify.VerifyOptions{Policy: policy})
	if err != nil {
		p.t.Fatal(err)
	}
	result, state := state.Extend(headers)
	if result.Outcome != verify.OutcomeAccept {
		p.t.Fatal(result)
	}
	if err := state.Save(filepath.Join(p.dir, "state.json")); err != nil {
		p.t.Fatal(err)
	}
}

// When the network has replaced its last momentums, the program stops until its owner
// follows docs/anchor-configuration.md.
func TestPaymentsCountAfterAReplacedBranch(t *testing.T) {
	text := documentedCommands(t, "anchor-configuration.md", "Start again from an older momentum")
	commands := func(p *shopProgram, count string) string {
		for _, part := range []string{"$((START + 10))", "--count 10 "} {
			if strings.Count(text, part) != 1 {
				t.Fatalf("the commands do not contain %q once", part)
			}
		}
		// Only the recorded momentums up to 5008 have version 1, so ten would need a profile.
		return "DIR='" + p.dir + "' PEERS='" + p.nodes + "'\n" + strings.NewReplacer("START + 10", "START + "+count, "--count 10 ", "--count "+count+" ").Replace(text)
	}
	files := func(dir string) string {
		t.Helper()
		var all []byte
		for _, name := range []string{"anchor.json", "state.json"} {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, raw...)
		}
		return string(all)
	}
	inspect := func(p *shopProgram, options ...string) queryCLIResult {
		t.Helper()
		return runQueryCLI(t, p.bins["zenon-spv"], append([]string{"inspect-state", "--genesis-config", filepath.Join(p.dir, "anchor.json"), "--state", filepath.Join(p.dir, "state.json")}, options...)...)
	}
	c, bundle := delayedInclusionBundle(t)

	p := newShopProgram(t, false)
	p.otherBranch(4, nil)
	p.peer.frontier.Store(5014)
	if out := p.pass(); !strings.HasPrefix(out, "later: ") || !strings.Contains(out, "ReasonRetainedHeaderMismatch") || strings.Count(out, "\n") != 1 {
		t.Fatalf("other momentums in the state: %s", out)
	}
	for _, count := range []string{"7", "6"} { // the second time with the result of the first
		use := "count " + count
		before := files(p.dir)
		if out, err := p.shell(commands(p, count)); err != nil {
			t.Fatalf("%s: the commands: %v: %s", use, err, out)
		}
		kept, err := filepath.Glob(filepath.Join(p.dir, "old-*"))
		if err != nil || len(kept) != 1 || files(kept[0]) != before {
			t.Fatalf("%s: the old files are not in one folder: %v %v", use, kept, err)
		}
		if err := os.RemoveAll(kept[0]); err != nil { // its name is the time in seconds
			t.Fatal(err)
		}
		// A state with the default size would drop its first momentums again.
		if small := inspect(p); small.code != 70 || !bytes.Contains(small.stderr, []byte("the state was saved with --retain-headers")) {
			t.Errorf("%s: the new state does not keep 4,096 headers: exit %d: %s%s", use, small.code, small.stdout, small.stderr)
		}
		if out := p.pass(); out != "" {
			t.Errorf("%s: with the new state: %s", use, out)
		}
		want := fmt.Sprintf("\ntip: 5008 %x ", bundle.Headers[7].HeaderHash)
		if got := inspect(p, "--retain-headers", "4096"); got.code != 0 || !strings.Contains(string(got.stdout), want) {
			t.Errorf("%s: the new state does not end with the right momentum: %s%s", use, got.stdout, got.stderr)
		}
	}

	// With another branch from the beginning, the commands must fail and change nothing.
	p = p.another(t, false)
	p.otherBranch(0, nil)
	p.peer.frontier.Store(5014)
	before := files(p.dir)
	if out, err := p.shell(commands(p, "7")); err == nil || !strings.Contains(out, "fetched momentum disagrees with --genesis-config") {
		t.Errorf("another branch from the beginning: %v: %s", err, out)
	}
	if files(p.dir) != before {
		t.Error("the commands failed but replaced a file")
	}

	// A state with a profile needs a new one for its new anchor. Here the payments count too.
	opts, _ := delayedOptions(t, c)
	p = p.another(t, true)
	p.otherBranch(4, opts.Policy.ProtocolProfile)
	p.peer.frontier.Store(5019)
	if out := p.pass(); !strings.HasPrefix(out, "later: zenon-spv: exit 1: ") || !strings.Contains(out, "ReasonBrokenLinkage") {
		t.Fatalf("other momentums in a state with a profile: %s", out)
	}
	withProfile := strings.Replace(documentedCommands(t, "header-versions.md", "Continue after a network starts v2"),
		"--genesis-config anchor.json", "--genesis-config anchor.json --protocol-profile profile.json", 1)
	if out, err := p.shell("V2=5009 PEERS=" + p.nodes + "\n" + withProfile); err != nil {
		t.Fatalf("the commands with a profile: %v: %s", err, out)
	}
	p.replace(`"anchor.json"`, `"anchor-v2.json"`)
	p.replace(`"state.json"`, `"state-v2.json"`)
	p.replace(`"profile.json"`, `"activation-v2.json"`)
	if out := p.pass() + p.pass(); strings.Count(out, "\n") != 2 || strings.Count(out, "paid: 1000 ") != 1 || strings.Count(out, "paid: 2000 ") != 1 {
		t.Errorf("with the new state and profile: %s", out)
	}
}

// Two pages name the list of known producers. It must end at the newest built-in
// checkpoint, because users trust both for the same reason. The hash itself needs the
// network, so a maintainer checks it as in docs/checkpoint-derivation.md.
func TestDocumentedProducerList(t *testing.T) {
	checkpoints := verify.MainnetCheckpoints()
	newest := checkpoints[len(checkpoints)-1].Height
	list := regexp.MustCompile("(?s)--from ([0-9]+) --through ([0-9]+) .{0,400}?`([0-9a-f]{64})`")
	var hashes []string
	for _, name := range []string{"accept-payments.md", "producer-set-verification.md"} {
		found := list.FindAllStringSubmatch(readPage(t, name), -1)
		if len(found) != 1 {
			t.Fatalf("%s names %d lists, want 1", name, len(found))
		}
		if from, through := fmt.Sprint(newest-4095), fmt.Sprint(newest); found[0][1] != from || found[0][2] != through {
			t.Errorf("%s: the list covers %s to %s, want %s to %s", name, found[0][1], found[0][2], from, through)
		}
		hashes = append(hashes, found[0][3])
	}
	if hashes[0] != hashes[1] {
		t.Errorf("the pages name different lists: %v", hashes)
	}
}

// readPage returns a page of docs. The core CI checkout leaves out docs, so a test of a
// page is skipped there. The full CI runs it.
func readPage(t *testing.T, name string) string {
	t.Helper()
	docs := filepath.Join("..", "..", "docs")
	if _, err := os.Stat(docs); errors.Is(err, fs.ErrNotExist) {
		t.Skip("this checkout has no docs")
	}
	page, err := os.ReadFile(filepath.Join(docs, name))
	if err != nil {
		t.Fatal(err)
	}
	// Git can check out the page with CRLF on Windows.
	return strings.ReplaceAll(string(page), "\r\n", "\n")
}

// paymentNode lists payments page by page, as a node does, and forwards every other
// request to the recorded node.
func paymentNode(t *testing.T, upstream string, unreceived, own []map[string]any, broken string) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		var request struct {
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		_ = json.Unmarshal(body, &request)
		if request.Method == broken || request.Method == "ledger.getAccountBlocksByHeight" && request.Params[1] == 77.0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var list []map[string]any
		more := false
		switch request.Method {
		case "ledger.getUnreceivedBlocksByAddress":
			list = unreceived[:min(len(unreceived), 500)]
			more = len(unreceived) >= 500
		case "ledger.getAccountBlocksByPage":
			list = own
		default:
			response, err := http.Post(upstream, "application/json", bytes.NewReader(body))
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			defer func() { _ = response.Body.Close() }()
			w.WriteHeader(response.StatusCode)
			_, _ = io.Copy(w, response.Body)
			return
		}
		page, size := int(request.Params[1].(float64)), int(request.Params[2].(float64))
		list = list[min(page*size, len(list)):min((page+1)*size, len(list))]
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"list": list, "more": more}})
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// findPython returns a working Python 3.9 or later. On Windows, python3 can be a stub
// that only opens the store.
func findPython(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"python3", "python"} {
		if path, err := exec.LookPath(name); err == nil &&
			exec.Command(path, "-c", "import sys, sqlite3; sys.exit(sys.version_info < (3, 9))").Run() == nil {
			return path
		}
	}
	t.Skip("no Python 3.9 or later on PATH")
	return ""
}
