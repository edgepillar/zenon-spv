# Accept payments

This page is for a program that receives ZNN or another token, for example a shop. It
checks every payment with `zenon-spv`, so a dishonest node cannot make one up. The
example is in Python and needs only the standard library. Any language that can start a
program [works the same way](#in-another-language), and a Go program can [use the
library](public-go-api.md#check-a-payment) for step 3.

The present release is a preview, and nobody outside this project has reviewed all of it. So
begin with small amounts.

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
   counts once, also after a restart.

A payment usually counts about five minutes after its momentum. `watch` stays six
momentums behind the nodes, ten known producers support a payment after about eleven more,
and a momentum takes 10 to 15 seconds. This is not final: the nodes can still replace their
last momentums. So [wait longer](#what-this-does-not-check) before you ship something that you
cannot afford to lose.

## Prepare

- Install `zenon-spv`, `fetch-bundle` and `derive-producer-schedule` as in the
  [quickstart](../README.md#quickstart). Their folder must be in `PATH`. The release archive
  contains all three. With Go, the last one is
  `github.com/edgepillar/zenon-spv/tools/derive-producer-schedule`.
- Make `anchor.json` and `state.json` as in [start from a built-in
  checkpoint](anchor-configuration.md#start-from-a-built-in-checkpoint). Do not start `watch`
  there, because the program below starts it itself. Run the program in the folder with
  these two files. If you have a `state.json` already, do not repeat this step. It would move
  the state on without checking the payments in between, and the program does that itself.
- Choose nodes that different people run, and best also one of your own. With two nodes
  both must answer, so nothing is confirmed while one is down. With three, add
  `"--quorum", "2"` to `PEERS`, and one of them can be down. The program can then be
  slower, by about 10 seconds for each payment. A node that contradicts the others cannot make a
  payment count, but it stops the program until you leave it out. Do not use a quorum of 1.
  It would let one node decide.
- Make the list of known producers once, in the shell of the checkpoint steps:

  ```sh
  derive-producer-schedule --peers "$PEERS" --from 12995905 --through 13000000 \
    --out "$DIR/known-producers.json"
  grep -q '"schedule_hash": "0009e6ae0df4233060b4515851d5077e5e2ed346ee9a62ff1e6284f7408332bf"' \
    "$DIR/known-producers.json" && echo "This is the right list."
  ```

  The right list has the `schedule_hash`
  `0009e6ae0df4233060b4515851d5077e5e2ed346ee9a62ff1e6284f7408332bf`. If the last line
  does not appear, delete the file and use other nodes.
  A payment counts only when ten of these producers support it, so all your nodes together
  cannot make one up without the keys of ten producers. See [known
  producers](producer-set-verification.md#11-known-producers), also for the origin of this
  list. With `PRODUCERS = []` the program runs without it, and your nodes together can then
  make up a payment. Programs before `v0.1.0-rc3` do not work with this page.

## The program

Save it as `shop.py` next to `anchor.json` and `state.json`, enter your address in `SHOP`,
and start it with `python3 shop.py`. It prints a line for each payment and keeps them in
`shop.db`. Each pass saves about 3 MB, so choose a longer pause than 30 seconds for an SD
card. As a service, or with the output in a file, start it with `python3 -u shop.py`.
Otherwise Python keeps back its messages for a long time.

**If you sell through orders,** add [your own code](#connect-a-payment-with-an-order) before the
first start. A payment that is recorded without it never reaches your orders. If you have
started too early, stop the program before the first sale, delete `shop.db`, and start again.
It then records the payments that the state still holds.

Start the program again after every change to the file. Put your own code into functions or
below the line that begins with `if __name__`, because on Windows and macOS Python reads the
file again for every list of payments.

```python
import collections, json, multiprocessing, random, re, sqlite3, subprocess, sys, tempfile, time, urllib.request

SHOP = "z1..."  # the address that receives the payments
TOKEN = "zts1znnxxxxxxxxxxxxx9z4ulx"  # ZNN
PEERS = ["--peers", "https://my.hc1node.com:35997,https://node.zenonhub.io:35997"]
ANCHOR = ["--genesis-config", "anchor.json"]
STATE = ["--state", "state.json", *ANCHOR, "--retain-headers", "4096"]
PRODUCERS = ["--known-producers", "known-producers.json", "--min-known-producers", "10"]
STEP = 1000  # momentums for each pass, much less than the state retains
NODES = PEERS[PEERS.index("--peers") + 1].split(",")


def check(text, form="z1[0-9a-z]{38}"):
    """Stops the program if an address is mistyped. A token has another form."""
    prefix, _, data = text.partition("1")
    values = ["qpzry9x8gf2tvdw0s3jn54khce6mua7l".find(c) for c in data]
    total = 1
    for value in [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix] + values:
        top, total = total >> 25, (total & 0x1FFFFFF) << 5 ^ value
        for bit, part in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            total ^= part * (top >> bit & 1)
    if total != 1 or -1 in values or not re.fullmatch(form, text):
        raise SystemExit(f"{text} is mistyped")


class Refused(Exception):
    """The verifier has the evidence for a block and does not accept it."""


def run(*command):
    """The output of a program. Every exit code except 0 is an error."""
    result = subprocess.run(command, capture_output=True, encoding="utf-8", errors="replace")
    if result.returncode != 0:
        text = " ".join((result.stderr or result.stdout).split())
        reasons = re.findall(r'"(?:stage|reason)":"(\w+)"', text)  # in a JSON report
        kind = Refused if command[1] == "verify-segment" and result.returncode in (1, 2) and reasons else RuntimeError
        raise kind(f"{command[0]}: exit {result.returncode}: {' '.join(reasons) or '...' + text[-300:]}")
    return result.stdout


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A node must not send this program to another address, for example in your own network."""
    def redirect_request(self, *_):
        return None  # so that the answer is an error


web = urllib.request.build_opener(NoRedirect)


def ask(node, method, *params):
    query = {"jsonrpc": "2.0", "id": 1, "method": "ledger." + method, "params": params}
    request = urllib.request.Request(node, json.dumps(query).encode(), {"content-type": "application/json"})
    try:
        with web.open(request, timeout=15) as answer:
            return json.loads(answer.read(10_000_000))["result"]  # a node must not fill the memory
    except OSError as error:
        raise RuntimeError(str(error)) from None  # this error can leave the process of hints


def hint(block):
    """The hash, payer, height and momentum of a payment as one text. A node can send anything, so all else is an error."""
    text = f'{block["hash"]} {block["address"]} {block["height"]} {block["confirmationDetail"]["momentumHeight"]}'
    return re.fullmatch("[0-9a-f]{64} z1[0-9a-z]{38} [0-9]{1,18} [0-9]{1,18}", text)[0]


def hints(node, address, first):
    """What a node calls payments to this address since that momentum, and whether these are all.
    This runs in a new process, which can read the file again. So it must not use the settings."""
    found = set()
    for page in range(10):  # a node lists at most ten pages of 50
        waiting = ask(node, "getUnreceivedBlocksByAddress", address, page, 50)
        blocks = (waiting["list"] or [])[:50]
        found.update(hint(block) for block in blocks)
        if len(blocks) < 50:
            break
    complete = not waiting["more"]
    # A payment leaves that list when a wallet receives it. The blocks of the address still name it.
    for page in range(20):  # the newest first
        own = (ask(node, "getAccountBlocksByPage", address, page, 50)["list"] or [])[:50]
        found.update(hint(block["pairedAccountBlock"]) for block in own if block["blockType"] == 3)
        if len(own) < 50 or own[-1]["confirmationDetail"] and own[-1]["confirmationDetail"]["momentumHeight"] < first:
            return found, complete  # all others are older than the state
    return found, False


def listed(address, first):
    """The payments that the nodes name, and how many nodes name each one. Nothing of this is verified yet.
    The second value is the number of nodes that gave a list, and the third tells whether all of these are complete."""
    found, lists, whole = collections.Counter(), 0, True
    for node in NODES:
        begun = time.monotonic()
        try:
            with multiprocessing.Pool(1) as pool:  # a process of its own can be stopped, whatever the node sends
                payments, complete = pool.apply_async(hints, (node, address, first)).get(timeout=100)
        except Exception as error:
            print(node, "gives no list of payments:", repr(error)[:300])  # it can contain a whole answer
            continue
        if not complete:
            print(node, "lists only some of the payments")
            whole = False
        if time.monotonic() - begun > 30:
            print(node, f"needed {time.monotonic() - begun:.0f} seconds for a list")
        found.update(payments)
        lists += 1
    return found, lists, whole


def follow():
    """Adds the next momentums to the state. When it is full, it drops as many old ones."""
    run("zenon-spv", "watch", "--once", *STATE, *PEERS, "--batch-size", str(STEP))


def checkable():
    """The first and the last momentum that can be checked."""
    state = json.loads(run("zenon-spv", "inspect-state", *STATE, *PRODUCERS, "--json"))
    age = time.time() - state["retained_window"]["tip_timestamp_unix"]
    if not 0 < age < 600:
        print(f"the newest momentum is {age / 60:.0f} minutes old: still catching up, nodes that stand still, or a wrong clock")
    span = state["retained_window"]["depth_eligible"] or {"from_height": 0, "through_height": 0}  # a new state
    last = span["through_height"]
    if PRODUCERS:
        supported = state["known_producers"]["through_height"] or 0
        if last - supported > 60:
            print("too few known producers signed the latest momentums, so new payments wait")
        last = min(last, supported)
    return span["from_height"], last


def verified(payer, height, momentum):
    """The block of a payment and its momentum, if the nodes agree on them and the verifier accepts them."""
    with tempfile.TemporaryDirectory() as folder:  # each check needs a file of its own
        bundle = folder + "/bundle.json"
        run("fetch-bundle", *PEERS, *ANCHOR, "--proof-only", "--height", str(momentum), "--count", "1",
            "--segments", f"{payer}:{height}", "--out", bundle)
        report = run("zenon-spv", "verify-segment", "--retained-only", "--json", "--show-blocks", *STATE, *PRODUCERS, bundle)
    row = json.loads(report)["results"][0]
    return row["block"], row["momentum"]


checked = set()  # the addresses that need no other look before the next step, each with the state
done = set()  # what this process has printed and does not check again
older = set()  # what it does not print again, but checks after you have put back an older state


def check_payments(db, address, first, last):
    """Records the payments to this address. The result is False if the next pass must look at it again."""
    found, lists, whole = listed(address, first)
    enough = int(PEERS[PEERS.index("--quorum") + 1]) if "--quorum" in PEERS else len(NODES)
    if lists < enough:
        raise RuntimeError("too few nodes give a list of payments")
    stay, late, failed, started = False, False, not whole, time.monotonic()
    # A single node can name payments that do not exist. So the ones that enough nodes name come first,
    # and the others in a random order, so that a node cannot always keep the same one waiting.
    for text in sorted(found, key=lambda text: (-found[text], random.random())):
        name, payer, height, confirmed = text.split()
        # All but enough nodes can be down or wrong. If more of them name a payment, it can be real.
        real, confirmed = found[text] >= min(enough, len(NODES) - enough + 1), int(confirmed)
        if (address, name) in done or db.execute("SELECT 1 FROM payments WHERE hash = ?", (name,)).fetchone():
            continue
        if confirmed < first:
            if real and (address, name) not in older and len(older) < 10_000:  # a node can invent many
                print(f"block {height} of {payer} to {address} in momentum {confirmed} is older than the state, so it is not checked")
                older.add((address, name))
            continue
        if confirmed > last:
            continue  # too early
        if found[text] < enough and time.monotonic() - started > 60:
            if not late:
                print("no time for more payments that only a few nodes name")
            late, stay = True, stay or real and confirmed < first + STEP  # the next step can drop its momentum
            continue
        try:
            block, momentum = verified(payer, height, confirmed)
            real = True
            amount = int(block["amount"])
            line = f'{amount} {block["token_standard"]} by {payer} to {block["to_address"]} in block {block["hash"]}'
            if block["to_address"] != address or block["token_standard"] != TOKEN or block["block_type"] not in (2, 4) or not amount:
                if (address, block["hash"]) not in done:  # not the name, because a node can call another block so
                    print("not counted:" if block["to_address"] == address else f"not a payment to {address}:", line)
                    done.add((address, block["hash"]))
                continue
            with db:  # one transaction, so settle the order of this address here as well, if new is 1
                new = db.execute("INSERT OR IGNORE INTO payments (hash, amount, momentum, time, data_hash) VALUES (?, ?, ?, ?, ?)",
                                 (block["hash"], amount, momentum["height"], momentum["timestamp_unix"], block["data_hash"])).rowcount
        except Refused as error:
            print(f"block {height} of {payer} to {address}:", error)
            failed = True
            continue
        except Exception as error:
            db.rollback()  # Python 3.9 can leave the transaction open when a commit fails
            print(f"block {height} of {payer} to {address}:", error)
            failed, stay = True, stay or real and confirmed < first + STEP  # the next step can drop its momentum
            continue
        if new:
            print("paid:", line)
    if stay:
        raise RuntimeError("the state stays as it is until the payments above are recorded")
    return not (late or failed)


def one_pass(db, addresses):
    """Checks every address, also after one has failed, and takes the next step when none is left."""
    first, last = checkable()
    left = False
    for address in addresses:
        if (address, first, last) in checked:
            continue  # it was checked since the last step, so only the ones that are left delay the next one
        try:
            if check_payments(db, address, first, last):
                checked.add((address, first, last))
        except Exception as error:
            print(f"later: {error} ({address})")
            left = True
    if not left:
        checked.clear()
        follow()  # only now, because it drops old momentums


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")  # a character that this system cannot print must not stop the program
    sys.stderr = sys.stdout  # so that a file with the output also says why the program has stopped
    check(SHOP), check(TOKEN, "zts1[0-9a-z]{22}")
    try:
        open("shop.lock", "a").close()  # an error if this program may not write here
        only = sqlite3.connect("shop.lock", timeout=0)
        only.execute("BEGIN EXCLUSIVE")  # the lock ends with this process, also after a crash
    except (OSError, sqlite3.OperationalError) as error:
        raise SystemExit(f"shop.py runs already in this folder, or it cannot write here: {error}")
    db = sqlite3.connect("shop.db")
    db.execute("CREATE TABLE IF NOT EXISTS payments (hash TEXT PRIMARY KEY, amount INTEGER, momentum INTEGER, time INTEGER, data_hash TEXT)")
    if db.execute("SELECT 1 FROM payments WHERE amount = 0").fetchone():
        raise SystemExit("shop.db has rows with the amount 0, which can hide real payments: see 'Update to a new version' on the page")
    while True:
        try:
            one_pass(db, [SHOP])
        except Exception as error:
            try:
                print("later:", error)
            except OSError:
                pass  # the output goes to a file, and the disk is full
        time.sleep(30)
```

## Connect a payment with an order

The program knows who paid, not what for. These rules avoid the usual mistakes:

- An order is paid when the sum of its payments reaches the price. Compare it yourself.
- Give each order an address of its own. Write a function that returns a list with the texts of
  all open addresses, above the line that begins with `if __name__`. With a table `orders` in
  `shop.db`, for example:

  ```python
  def open_addresses(db):
      return [row[0] for row in db.execute("SELECT address FROM orders WHERE open = 1")]
  ```

  In the last lines of the program, use it in the place of `[SHOP]`:

  ```python
              one_pass(db, open_addresses(db))
  ```

  `SHOP` can then be any of your addresses. In `check_payments`, `address` is the one that the
  customer has paid to. Call `check(address)` when you create an order, because the state cannot
  go on while one address is mistyped. It ends the program with `SystemExit`, so catch that in a
  web service. Each open address takes a few seconds. If one fails, the program still checks the
  others, and tries only the failed one again before the next step. Until then newer payments
  wait, for all addresses. So close an order that nobody has paid after some days, and
  do not check its address any longer. Count these days up to the time of the `oldest`
  momentum in `inspect-state`, not up to now. Only then the program has checked every payment
  from before the end. An order that is closed earlier can miss its payment. After that time,
  keep the address until `oldest` has changed once more. In between, the program looks at it
  again and names a payment that has become too old. Keep the address of a paid order just as
  long, because a customer can pay twice. So mark an order as paid in another column than `open`.
- Or ask the customer to put the order number into the data field of the payment. The
  SHA3-256 hash of that text is `data_hash`, in Python
  `hashlib.sha3_256(b"order 1234").hexdigest()`.
- Do not accept the hash of a block as proof that this customer paid. Everybody can copy
  it from an explorer.
- Ignore a payment that is older than the order. Compare its `momentum` with the height of
  the `tip` in `inspect-state` at the time of the order. This also works with a wrong
  clock. `time` tells when the momentum was made, in seconds since 1970, for example for
  your bookkeeping.
- Mark the order as paid in the transaction that records the payment. Then a crash
  cannot separate the two. Do it only if `new` is 1, so that it happens once. Add this code
  [before the first start](#the-program).
- Deliver what your own table says, not what the program prints. It prints `paid:` after it has
  recorded the payment. If it crashes in between, the line never appears. After you have put
  back a copy of `shop.db`, the line appears again.
- Do not delete a row of `shop.db`, for example after a refund. While the state holds the
  payment, the program would record it again.
- Calculate prices with integers or `Decimal`. `1.1 * 10**8` is 110000000.00000001, and an
  exact payment would be too small. ZNN and QSR have 8 decimals, and another token can
  have another number.

## Keep it running

A program that you start in a terminal ends with the terminal. On Linux with systemd, save this
as `/etc/systemd/system/shop.service`, with your user, your folders and your version:

```ini
[Unit]
Description=Payments of the shop
Wants=network-online.target
After=network-online.target

[Service]
User=shop
WorkingDirectory=/home/shop/payments
Environment=PATH=/home/shop/zenon-spv-v0.1.0-rc4-linux-amd64:/usr/bin:/bin
ExecStart=/usr/bin/python3 -u shop.py
Restart=always
RestartSec=60

[Install]
WantedBy=multi-user.target
```

`sudo systemctl enable --now shop` starts it, now and after each start of the computer, and
`journalctl -u shop -f` shows what it prints. Stop it with `sudo systemctl stop shop` before you
change something. On macOS (launchd) and Windows (Task Scheduler) a service needs the same: the
folder with `shop.py`, a `PATH` with the programs, and a restart after a failure.

- **Every day,** look at the new lines, and make [a copy](#keep-copies-and-move-to-another-computer).
  The [table](#when-a-payment-does-not-arrive) explains the lines. One with `later:` now and then
  is normal.
- **Every month,** see whether new copies arrive and whether there is a [new
  release](https://github.com/edgepillar/zenon-spv/releases), and receive the waiting payments with
  a wallet.

## Keep copies and move to another computer

Without copies, a broken disk takes away the list of payments that have counted. Save this as
`backup.py` next to `shop.py`:

```python
import shutil, sqlite3, sys, time
from pathlib import Path

work = Path(sys.argv[1], time.strftime("unfinished-%Y-%m-%d-%H%M%S"))
work.mkdir()
for name in ("state.json", "anchor.json", "known-producers.json", "shop.py", "backup.py"):
    shutil.copyfile(name, work / name)
source = sqlite3.connect("file:shop.db?mode=rw", uri=True)  # an error if it is missing
target = sqlite3.connect(str(work / "shop.db"))
source.backup(target)  # a plain copy can catch the database in the middle of a change
target.close(), source.close()
work.rename(Path(sys.argv[1], work.name.replace("unfinished", "shop")))
```

If your shop has more files, for example a module of your own, add their names to the list. Run
it every day in the folder of the shop. The shop can keep running. Name a folder on another disk
or computer. Create `copies` on that disk yourself, one folder for each shop. Then a run fails
when the disk is missing, and two shops cannot mix their files. In a crontab the line is:

```
15 4 * * * cd /home/shop/payments && /usr/bin/python3 backup.py /mnt/disk/copies
```

Each run adds a folder `shop-…` of about 4 MB with all six files. Keep several of them, and
look now and then whether new ones arrive. A folder `unfinished-…` is from a run that failed,
so delete it.

**If only the state is damaged,** stay in the folder of the shop. Stop `shop.py`, replace
`state.json` and `anchor.json` with the ones from a copy, and start it again. Keep `shop.db`,
because an older one does not know the latest payments. If the program then prints
`exit 70: state`, the copy is damaged too, so take an older one.

**After a broken disk, or for another computer:**

1. Stop the program on the old computer and its daily copies, and do not start them there
   again. Two shops would both count each payment, and you could deliver twice. For a planned
   move, make one more copy now.
2. Install the programs on the new computer as in [Prepare](#prepare), and bring the newest
   folder `shop-…` there. It can have another operating system.
3. Take all files from the same copy. A `state.json` that is newer than `shop.db` leaves out
   the payments in between. An older one is safe.
4. The copy does not know what happened since then. Before you start, enter your own orders
   since the copy again, with their addresses. Otherwise their payments can get too old to be
   checked. Also switch off automatic delivery, because the payments since the copy count again,
   and the copy does not know which parcels have left.
5. Start `shop.py` in that folder, and set up the daily copies there.
6. Wait until `the newest momentum is … minutes old` no longer appears. Then compare every
   order that your table calls paid but not sent with your mail or your shipping list. A parcel
   that left after the copy is not marked as sent in it. After that, switch automatic delivery on
   again.

## Update to a new version

The released programs and the Python program on this page are separate. A new version of one
does not repair the other, so update both:

1. Stop the Python program, and copy its folder. Use this copy only to look up your settings
   and your own code. Never put its `shop.db` back: it does not know the later payments, so the
   program would count them again, and you could deliver twice.
2. Keep `anchor.json`, `state.json`, `known-producers.json` and `shop.db`. `v0.1.0-rc4` uses
   the files of `v0.1.0-rc3` without a change.
3. In a new terminal, `zenon-spv version` and `fetch-bundle version` must show the newest
   release. For `v0.1.0-rc4`, the line `source:` has `git 24de9aa…` for the programs of the
   archive, and `module v0.1.0-rc4` after `go install`. If not, install the new
   programs as in the [quickstart](../README.md#quickstart), and take the folder of the old
   ones out of `PATH`, also in a file such as `.zshrc` and in the settings of a service.
4. Save the new `shop.py` and [`backup.py`](#keep-copies-and-move-to-another-computer). Enter
   your settings one by one. Do not paste all old settings over the new ones, because a new
   version can have more. Then add your own code again, before you start the program: a
   payment that it records without your code never reaches your orders. In your own code
   inside `check_payments`, write `address` where an older program had `SHOP`. Otherwise the
   payments of all addresses count for the order of one. If you check several addresses, do not
   copy your old last lines: [one line](#connect-a-payment-with-an-order) takes their place.
5. If you have settled an order by hand because its payment was missing, mark it as settled in
   your own table. The new program can find that payment now, and you could deliver twice.
6. Start `shop.py`. If it stops and names `rows with the amount 0`, an older program has
   written them, for every block that does not count and after a mistake also for real
   payments. Without these rows, the new program checks the blocks again. First see whether you
   have set a payment to 0 yourself, for example after a refund, and change it to -1. Otherwise
   it counts again. If you copied the rows to a table of your own, delete them there too. Then
   run this in the folder with `shop.db`, and start the program again:

   ```sh
   python3 -c "import sqlite3; db = sqlite3.connect('shop.db'); db.execute('DELETE FROM payments WHERE amount = 0'); db.commit()"
   ```

   If you keep the amount in another column, use its name in this command and in the program.
7. Look for orders that are still not paid when `the newest momentum is … minutes old` no
   longer appears. An older program can have left out their payments, so [check older
   payments](#check-older-payments) too. The program catches up by itself, also after a stop
   of several days.

To go back to an older release, change only the released programs. Keep all files of the shop,
also the new `shop.py`: an old one brings back its faults, and writes new rows with the amount 0.
This page needs `v0.1.0-rc3` or later. Do not stay with rc3, because a hostile node can make
it [use several gigabytes of memory](SECURITY.md#supported-versions).

Older copies of the Python program have these faults:

- **Before 26 December 2026:** one node can stop it with an odd answer, or make it use several
  gigabytes of memory. It can also lose payments while the database does not work.
- **From 25 to 27 December 2026, on Windows and macOS, and with Python 3.14 on Linux:** when it
  checks several addresses, or when you change `SHOP` while it runs, it can leave out real
  payments or record them with the amount 0.
- **Before 28 December 2026:** with several addresses, one node can make it record a real
  payment with the amount 0.
- **Before 29 December 2026:** if all nodes must answer, as with two nodes, one of them can
  hide a payment until it is too old to be checked. The program names the payment only while it
  is still in the state.
- **Before 1 January 2027:** with several addresses, one that fails keeps the program from
  checking the ones after it. With many addresses and a node that fails now and then, it hardly
  goes on. No payment gets lost, but it can count hours later.

## Check older payments

The program checks every payment whose momentum the state holds, usually those of the last
eleven hours. For each older one that is not in `shop.db` it prints `is older than the state`,
with the address and the momentum. This is normal for payments from before you used the
program, and for other tokens. If it should have counted, give the program an older state:

1. Stop the program. While it runs, it can save its own state over the older one.
2. Find a [copy](#keep-copies-and-move-to-another-computer) that begins early enough. In its
   folder, this shows its `oldest` momentum, which must not be higher than the momentum in the
   message:

   ```sh
   zenon-spv inspect-state --state state.json --genesis-config anchor.json --retain-headers 4096
   ```

3. Put back `anchor.json` and `state.json` from this copy. Keep `shop.db`.
4. Start the program. It checks every payment since then, and counts none twice.

Without such a copy, make both files again with the two blocks of commands in [start from a
built-in checkpoint](anchor-configuration.md#start-from-a-built-in-checkpoint). In the first
block, set `DIR` to a new folder. Before the second block, set `TIP` to the momentum of the
oldest missing payment, for example `TIP=14905204`. The new state then ends just before it. If a
step fails, paste the first block, set `TIP` again, and paste the second one. Do not start
`watch` there. Put the two files in the place of the old ones as above.

A payment that the program has refused with `ReasonMissingProof` is refused again. See this
reason below.

## When a payment does not arrive

| The program prints | Meaning |
| --- | --- |
| nothing | It is too early, or the payment went to another address. |
| `not counted:` | The block is confirmed, but it pays in another token, for example QSR instead of ZNN, or nothing. The line shows the amount and the token. It is not in `shop.db`, so this line appears again after each start. If `SHOP` or `TOKEN` was wrong, correct it and start the program again. Then it counts the payments that the state still holds. The ones that it has counted in the wrong token stay in `shop.db`, so look at the lines with `paid:` too. |
| `not a payment to` | A node has listed a payment under a wrong address. The line shows the right one. If that is yours too, the program checks the payment there. You need not do anything. |
| `the newest momentum is … minutes old` | New payments wait, because the nodes stand still or are far behind, or because the program is still catching up after a pause. Or the clock of this computer is wrong. Then payments count as usual. A negative number is a slow clock. |
| `gives no list of payments` | This node does not answer, or it sends something else than a list. The others are enough if they reach the quorum. If it goes on, replace the node. |
| `needed … seconds for a list` | The node is slow, or it delays you on purpose. With many addresses this adds up to hours. If it goes on, replace the node. |
| `later: too few nodes give a list` | The same for so many nodes that the quorum is missing. New payments wait. If you check several addresses and the line always ends with the same one, that one can be mistyped. |
| `lists only some of the payments` | New payments may be missing until a wallet receives the waiting ones. See the two limits below. |
| `no time for more payments` | A node names many payments that the others do not know. The ones that enough nodes name count all the same. If this goes on, leave out one node after the other to find it. |
| `later: the state stays as it is` | The program could not record a payment that soon gets too old to be checked. Repair what the lines above it name, for example the database or a node. New payments wait until then, also the ones to other addresses. |
| `later: check_payments()` | You have copied the last lines or the function `check_payments` of an older program. Take the ones of this page, and add only your own lines to them. For the last lines see [several addresses](#connect-a-payment-with-an-order). |
| `later:` with `exit 2: ReasonMissingEvidence` at the end | `state.json` is missing. Put it back. If you make a new one as in [Prepare](#prepare), the program does not check the payments before it. |
| `later:` with `exit 2` and any other text | A node does not answer, or the nodes disagree. The program continues when they agree again. If this goes on, the message names two nodes that disagree, for example `peer[3]` and `peer[1]`, the third and the first in `PEERS`. Leave out one after the other to find the wrong one. |
| `later:` with `exit 70: genesis` | `anchor.json` is missing or damaged. Or the program was started in another folder, for example by a service. |
| `later:` with `exit 70: known_producers` | `known-producers.json` is missing or damaged, or it names fewer producers than required. |
| `later:` with `exit 70` and any other text | The state cannot be opened or saved, for example because the disk is full or another `watch` uses it. Or it is damaged, or belongs to another `anchor.json`. Then put back both from [a copy](#keep-copies-and-move-to-another-computer), and keep `shop.db`. On Windows, `Access is denied` now and then is normal while `backup.py` copies the state: the next pass works. |
| `later:` with `exit 64`, or `later: 'tip_timestamp_unix'` | The programs are older than `v0.1.0-rc3`. Install the newest release. Or one of the settings at the top is mistyped. |
| `later: [Errno 2]` or `later: [WinError 2]` | The programs are not in `PATH`, for example in a service. |
| `rows with the amount 0` | An older `shop.py` has written to `shop.db`. The program stops, because such a row can hide a real payment. Do step 6 of [the update](#update-to-a-new-version). |
| `runs already in this folder` | You have started `shop.py` a second time, for example by hand while a service runs it. The second one stops. |
| `is mistyped` | `SHOP` still contains the example, or `SHOP` or `TOKEN` has a typing mistake. Or it is something else, for example an address of another network. The program stops. |
| `later: name …` with `is not defined` | A setting is missing at the top. Compare the settings with those on this page. Or a function of your own is below the line that begins with `if __name__`. |
| `no column named time` | `shop.db` is from the page before 24 December 2026. Stop the program, and run this once: `python3 -c "import sqlite3; sqlite3.connect('shop.db').execute('ALTER TABLE payments ADD COLUMN time INTEGER')"` |
| `too large to convert to SQLite INTEGER` | The amount needs more than 64 bits. With 18 decimals this begins at 9.2 tokens. Make the column `amount` with the type `TEXT`, store `str(amount)`, and compare it as `int(amount)` in Python. In SQL, `'9'` is larger than `'10'`. Do this before you accept such a token, because the program does not go on without recording the payment. |
| `later:` with `exit 1` or `ReasonRetainedHeaderMismatch` | The nodes contradict the state, and new payments wait. Stop the program, and [find out who is right](anchor-configuration.md#start-again-from-an-older-momentum). That page also shows how to go on if the network has replaced its last momentums. |
| `too few known producers` | Your nodes may supply made-up momentums. Stop the program and use other nodes. Do not make a new list with the old ones, because it would contain their keys. If other nodes give the same message, too few producers of the list are still active. Then make a [new list](producer-set-verification.md#11-known-producers). If this has lasted for more than eight hours, or the program was still catching up, [check older payments](#check-older-payments) afterwards. |
| `is older than the state` | The payment was confirmed before the first momentum in the state. For the old payments of an address this is normal when you start. If one should be in `shop.db`, [check older payments](#check-older-payments). |
| `ReasonMissingProof` | If the payer is an embedded contract (`z1qxemdedded…`), the payment can be real. Some momentums [do not name such a payment](contract-batches.md#sends-that-no-momentum-names), and this version cannot check it. Look it up in an explorer or in a node of your own, and settle the order by hand. For any other payer, a node named a wrong momentum, and the entry of the other node counts. |
| `ReasonProtocolProfileRequired` or `ReasonProtocolProfileCoverage` | The network has started version 2 momentums, or your profile for them has ended. New payments wait. [Continue with a profile](header-versions.md#continue-after-a-network-starts-v2). Then use the three new files: `ANCHOR = ["--genesis-config", "anchor-v2.json"]` and `STATE = ["--state", "state-v2.json", *ANCHOR, "--retain-headers", "4096", "--protocol-profile", "activation-v2.json"]`. Name them in `backup.py` too. |
| `later:` with any other text | This pass has failed, and the program tries again. The state stays as it is, so no payment gets lost. If it goes on for hours, [open an issue](https://github.com/edgepillar/zenon-spv/issues) with this line. |

If your nodes did supply made-up momentums, they are in `state.json`. Choose other nodes
for `PEERS`, and [start again from an older
momentum](anchor-configuration.md#start-again-from-an-older-momentum). Keep `shop.db` and
`known-producers.json`. The program then finds the real payments since that momentum. This
does not work if even the oldest momentum in the state is made up, usually after eleven
hours or more. Then put back `state.json` and `anchor.json` from an older
[copy](#keep-copies-and-move-to-another-computer). In a good copy, this command shows support
up to about 20 momentums below the tip:

```bash
zenon-spv inspect-state --state state.json --genesis-config anchor.json \
  --retain-headers 4096 --known-producers known-producers.json --min-known-producers 10
```

Without a copy, make a new state from the checkpoint. Payments before its first momentum
are then not checked.

After a pause the program catches up by 1,000 momentums in each pass. Because the state
holds more than that, it also finds the payments of a pause that was longer than the
state. Two limits belong to the lists of the nodes:

- A node lists at most 500 payments that wait for you, in the order of their hashes. If
  more wait, a new one may be missing, and both nodes leave out the same ones. Everybody
  can cause this with 500 tiny payments. So receive them with a wallet from time to time.
  With an address for each order, only that order has to wait.
- For payments that you have received, the program reads the blocks of your account since
  the first momentum in the state, but at most the newest 1,000.

The program prints `lists only some of the payments` when one of them is reached. After a
wallet has received the payments, the program finds them among the blocks of your account.

## What this does not check

- **Which branch survives.** A node replaces up to 30 of its momentums with a longer
  branch. For a large amount add `"--window", "medium"` to `STATE`, and require 20 known
  producers. The payment then waits for 60 momentums, about 15 minutes. This does not
  settle a split of the network. On 15 November 2026, 44 of 86 producers left at once,
  probably because older node versions refuse a transaction of that momentum. After such an
  event only an updated node of your own tells which branch counts, and `shop.db` can
  contain payments of another one.
- **The honesty of ten producers.** One operator can run several. See [known
  producers](producer-set-verification.md#11-known-producers) and the [trust
  model](trust-model.md#what-accept-does-not-prove).
- **Your balance.** The tokens of a confirmed payment wait until a wallet receives them.

## In another language

A program in another language needs the same steps. These points are easy to miss:

- Exit code 0 of `verify-segment` means only that this block is in the chain you follow.
  Compare `to_address`, `token_standard`, `amount` and `block_type` yourself. Type 2 is a
  payment of a user, and type 4 one of an embedded contract, for example a reward. Type 4
  has no signature, so do not require `SIGNATURE_AUTHENTICITY` for it. Some payments of type
  4 [cannot be checked](contract-batches.md#sends-that-no-momentum-names).
- A node lists waiting payments in the order of their hashes, not of their time. So do not
  stop at the first payment that you know, and look at the field `more`. It is `true` when
  the list may be incomplete.
- A node can send anything. So check the type and the length of every value before you use or
  print it, take at most as many entries as you asked for, and limit the time and the size
  of the whole answer. A timeout for each read is not enough. Do not follow redirects,
  because a node could send your program to an address in your own network. An error message
  can contain text of the node too, so limit its length, and test that your program can
  print any character.
- A node can put a real payment into the list of another address. So never remember a block
  as unimportant for all your addresses, only for the one that you have checked.
- One node can list many payments that do not exist. So first check the ones that enough
  nodes name, and limit the time for the others. If too few nodes give a list, try again
  before the next step.
- One node can also hide a payment and refuse the evidence for it. With two nodes, only the
  other one then names it. So do not take the next step while the evidence is missing for an
  old payment that more nodes name than can be wrong.
- Take the hash of the payment from the report of `verify-segment`, not from the list. A
  node can list one payment with several hashes.
- Every step of `watch` drops as many old momentums as it adds. So first check the payments,
  and take the next step only when they are recorded. Otherwise a payment can get too old
  to be checked while your database does not work.
- With several addresses, go on with the next one after a failure. Then repeat only the ones that
  have failed or had an incomplete list, and take the next step when none fails. If you repeat all
  of them after each failure, many addresses and a node that fails now and then can stop you.
- `fetch-bundle` exits with 1 after any failure, for example when a node does not answer. That
  does not mean that the payment is wrong. Try again later.
- [Verification reports](verification-reports.md) describes the fields and reasons.
