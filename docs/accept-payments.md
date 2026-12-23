# Accept payments

This page is for a program that receives ZNN or another token, for example a shop. It
checks every payment with `zenon-spv` and does not have to believe a node. The
example is in Python and needs only the standard library. Any language that can start a
program works the same way, and a Go program can [use the library](public-go-api.md#check-a-payment)
for step 3.

## How it works

A payment is a *send block* in the payer's account chain, and a *momentum* confirms it.
The program repeats four steps:

1. **Follow the chain.** `zenon-spv watch --once` verifies the new momentums and keeps
   the last 4,096 in `state.json`.
2. **Find payments.** Each node lists the blocks that pay to your address. The program
   uses these lists only as hints. A false entry fails in step 3, and a missing one is in
   the list of the other node.
3. **Verify.** `fetch-bundle` collects the evidence for one block from both nodes, and
   `zenon-spv verify-segment` checks it against the state.
4. **Record once.** The hash of the block is the key in the database. So a payment
   counts once, also after a restart or when several programs run at the same time.

A payment counts about three minutes after its momentum. `watch` stays six momentums
behind the nodes, the verifier needs six more after the payment, and a momentum takes 10
to 15 seconds. By then, five known producers support it almost always.

## Prepare

- Install `zenon-spv`, `fetch-bundle` and `derive-producer-schedule` as in the
  [quickstart](../README.md#quickstart). Their folder must be in `PATH`.
- Make `anchor.json` and `state.json` as in [start from a built-in
  checkpoint](anchor-configuration.md#start-from-a-built-in-checkpoint). Leave out its last
  command, because the program below starts `watch` itself. Run it in the folder with
  these two files.
- Choose nodes that different people run, and best also one of your own. With two nodes
  both must answer, so nothing is confirmed while one is down. With three, add
  `"--quorum", "2"` to `PEERS`, and one of them can be down. Do not use a quorum of 1. It
  would let one node decide.
- Make a list of real producers once, in the shell of the checkpoint steps. It reads the
  latest 4,096 momentums in a few seconds:

  ```sh
  go build ./tools/derive-producer-schedule
  ./derive-producer-schedule --peers "$PEERS" --from $((START - 4095)) --through "$START" \
    --out "$DIR/producers.json"
  ```

  The tool recommends three nodes or more for this step. Keep the file. A payment counts
  only when five of these producers support it, so later not even all your nodes together
  can make one up. See [known
  producers](producer-set-verification.md#11-known-producers). `v0.1.0-rc2` does not have
  this option. Build the programs from `main`, or set `PRODUCERS = []`.

## The program

Save it as `shop.py` next to `anchor.json` and `state.json`, enter your address in `SHOP`,
and start it with `python3 shop.py`. It prints a line for each payment and keeps them in
`shop.db`. Each pass saves about 3 MB, so choose a longer pause than 30 seconds for an SD
card.

```python
import json, sqlite3, subprocess, tempfile, time, urllib.request

SHOP = "z1qzlytaqdahg5t02nz5096frflfv7dm3y7yxmg7"  # the address that receives the payments
TOKEN = "zts1znnxxxxxxxxxxxxx9z4ulx"  # ZNN
PEERS = ["--peers", "https://my.hc1node.com:35997,https://node.zenonhub.io:35997"]
ANCHOR = ["--genesis-config", "anchor.json"]
STATE = ["--state", "state.json", *ANCHOR, "--retain-headers", "4096"]
PRODUCERS = ["--known-producers", "producers.json", "--min-known-producers", "5"]


def raw(text):
    """The bytes of a z1... or zts1... text in hexadecimal, as in a bundle."""
    prefix, data = text.split("1", 1)
    values = ["qpzry9x8gf2tvdw0s3jn54khce6mua7l".index(c) for c in data]
    check = 1
    for value in [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix] + values:
        top, check = check >> 25, (check & 0x1FFFFFF) << 5 ^ value
        for bit, part in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            check ^= part * (top >> bit & 1)
    if check != 1:
        raise ValueError(f"{text} is mistyped")
    bits = "".join(f"{value:05b}" for value in values[:-6])
    return f"{int(bits, 2):0{len(bits) // 4}x}"


def run(*command):
    """The output of a program. Every exit code except 0 is an error."""
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        reason = " ".join((result.stderr or result.stdout).split())[-300:]
        raise RuntimeError(f"{command[0]}: exit {result.returncode}: ...{reason}")
    return result.stdout


def ask(node, method, *params):
    query = {"jsonrpc": "2.0", "id": 1, "method": "ledger." + method, "params": params}
    request = urllib.request.Request(node, json.dumps(query).encode(), {"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=15) as answer:
        return json.load(answer)["result"]["list"] or []


def listed():
    """What the nodes call payments to the shop. Nothing of this is verified yet."""
    found = set()
    for node in PEERS[1].split(","):
        try:
            rows = []
            for page in range(10):  # a node lists at most ten pages of 50
                rows += ask(node, "getUnreceivedBlocksByAddress", SHOP, page, 50)
                if len(rows) < 50 * (page + 1):
                    break
            # A payment leaves that list when a wallet receives it. The shop's own blocks still name it.
            rows += [b["pairedAccountBlock"] for b in ask(node, "getAccountBlocksByPage", SHOP, 0, 50) if b["blockType"] == 3]
            found |= {(b["hash"], b["address"], b["height"], b["confirmationDetail"]["momentumHeight"]) for b in rows}
        except Exception as error:
            print(node, "gives no list of payments:", repr(error))
    return found


def checkable():
    """Follow the chain by up to 1,000 momentums. Returns the first and the last momentum that can be checked."""
    run("zenon-spv", "watch", "--once", *STATE, *PEERS, "--batch-size", "1000")
    state = json.loads(run("zenon-spv", "inspect-state", *STATE, *PRODUCERS, "--json"))
    span = state["retained_window"]["depth_eligible"]
    last = span["through_height"]
    if PRODUCERS:
        supported = state["known_producers"]["through_height"] or 0
        if last - supported > 60:
            print("too few known producers signed the latest momentums, so new payments wait")
        last = min(last, supported)
    return span["from_height"], last


def verified(payer, height, momentum):
    """The block of a payment, after the nodes agreed on it and the verifier accepted it."""
    with tempfile.TemporaryDirectory() as folder:  # each check needs a file of its own
        bundle = folder + "/bundle.json"
        run("fetch-bundle", *PEERS, *ANCHOR, "--proof-only", "--height", str(momentum), "--count", "1",
            "--segments", f"{payer}:{height}", "--out", bundle)
        run("zenon-spv", "verify-segment", "--retained-only", *STATE, bundle)
        with open(bundle) as file:
            return json.load(file)["segments"][0]["blocks"][0]


reported = set()


def check_payments(db):
    first, last = checkable()
    for name, payer, height, momentum in listed():
        if momentum > last or db.execute("SELECT 1 FROM payments WHERE hash = ?", (name,)).fetchone():
            continue  # too early, or done
        if momentum < first:
            if name not in reported:
                print(f"block {height} of {payer} is older than the state, so it is not checked")
            reported.add(name)
            continue
        try:
            block = verified(payer, height, momentum)
        except Exception as error:
            print(f"block {height} of {payer}:", error)
            continue
        ours = block["toAddress"] == raw(SHOP) and block["tokenStandard"] == raw(TOKEN) and block["blockType"] in (2, 4)
        amount = block["amount"] if ours else 0
        with db:  # one transaction, so settle the order here as well
            new = db.execute("INSERT OR IGNORE INTO payments VALUES (?, ?, ?, ?)",
                             (block["hash"], amount, momentum, block["dataHash"])).rowcount
        if new and amount:
            print("paid:", amount, "by", payer, "in block", block["hash"])


if __name__ == "__main__":
    raw(SHOP), raw(TOKEN)  # stops here if one of them is mistyped
    db = sqlite3.connect("shop.db")
    db.execute("CREATE TABLE IF NOT EXISTS payments (hash TEXT PRIMARY KEY, amount INTEGER, momentum INTEGER, data_hash TEXT)")
    while True:
        try:
            check_payments(db)
        except Exception as error:
            print("later:", error)
        time.sleep(30)
```

## Connect a payment with an order

The program knows who paid, not what for. These rules avoid the usual mistakes:

- Give each order an address of its own. Or ask the customer to put the order number into
  the data field of the payment. The SHA3-256 hash of that text is `data_hash`, in
  Python `hashlib.sha3_256(b"order 1234").hexdigest()`.
- Do not accept the hash of a block as proof that this customer paid. Everybody can copy
  it from an explorer.
- Ignore a payment that is older than the order. Compare its `momentum` with the height of
  the chain at the time of the order.
- Mark the order as paid in the transaction that records the payment. Then a crash
  cannot separate the two.
- Calculate prices with integers or `Decimal`. `1.1 * 10**8` is 110000000.00000001, and an
  exact payment would be too small. ZNN and QSR have 8 decimals, and another token can
  have another number.

## When a payment does not arrive

| The program prints | Meaning |
| --- | --- |
| nothing | It is too early, or the payment went to another address. |
| `later:` with `exit 2` | A node does not answer, or the nodes disagree. The program continues when they agree again. |
| `later:` with `exit 70` | The state cannot be opened or saved, for example because the disk is full or another `watch` uses it. |
| `later:` with `exit 1` | The nodes contradict the state. Do not continue before you know why. |
| `too few known producers` | The nodes may supply made-up momentums. Compare them with an explorer. If the network is fine and your list is old, make a new one. |
| `is older than the state` | The payment was confirmed before the first momentum in the state. The [live example](../README.md#try-it-against-live-mainnet) shows how to check an old block. |
| `ReasonMissingProof` | A node named a wrong momentum. The entry of the other node counts. |
| `ReasonProtocolProfileRequired` | The network has started version 2 momentums. [Continue with a profile](header-versions.md#continue-after-a-network-starts-v2), and add `"--protocol-profile"` with its file to `STATE`. |

After a pause the program catches up by 1,000 momentums in each pass. Because the state
holds more than that, it also finds the payments of a pause that was longer than the
state. Two limits belong to the lists of the nodes:

- A node lists at most 500 payments that wait for you, so receive them with a wallet from
  time to time.
- For payments that you have received, the program reads the newest 50 blocks of your
  account. If you make more blocks between two passes, read more pages.

## What this does not check

- **Your nodes on the first day.** They supply the momentums after the checkpoint and the
  list of producers. If all of them lied then, the program would not notice. Compare the
  tip and the producers with an explorer. See the [trust
  model](trust-model.md#what-accept-does-not-prove).
- **Finality.** Six momentums are the smallest depth. For a large amount add `"--window",
  "medium"` to `STATE` for 60 momentums, or `"high"` for 360.
- **Your balance.** The tokens of a confirmed payment wait until a wallet receives them.
