# Querying a retained window

Use `--retained-only` to verify content commitments or account segments against
an existing trusted local state without downloading or extending headers.
This is an explicit query mode on `verify-commitment`, `verify-segment`, and
`verify-state-value`. It does not write the state file, including after ACCEPT.

```sh
zenon-spv verify-segment --retained-only \
  --state state.json --genesis-config anchor.json \
  --show-context proof.json
```

`proof.json` uses the existing bundle format, with `headers` empty, null, or
omitted and the relevant commitments/segments present. Its `chain_id` must
match the configured anchor. As with normal trusted resume, `claimed_genesis`
is informational once the saved state's anchor has been checked against the
configured anchor. Supply the same protocol profile and any required producer
schedule used for the query's trust policy. With explicit retention, also
supply the reviewed `--retain-headers K` and `--expect-context` pin; schema 3
state refuses an omitted K. [K/W separation](retention-policy.md) allows
several depth-eligible heights and delayed proofs without lowering W.

[`fetch-bundle --proof-only`](fetch-bundle.md#evidence-for-an-existing-retained-window)
assembles this format directly from the selected RPC peers. Choose a range
covering commitments inside the retained window with enough depth. The fetcher
does not extend or authenticate the saved state, and successful collection is
not a proof verdict. Missing matches do not establish absence or a zero balance.

Known top-level bundle fields must occur at most once. Repeated `headers`,
commitment/segment/proof arrays, or identity fields are parse errors, including
case variants, escaped names, and equivalent Unicode case forms. A later empty
array or null cannot erase earlier evidence. This guard also applies to normal
bundle loading and direct JSON decoding; unambiguous case variants and unrelated
extension fields remain compatible. Successful decoding replaces the object;
failed decoding leaves the existing receiver unchanged.

## Check a payment from another language

A Go program can use [`VerifyAccountBlock`](public-go-api.md#check-a-payment). In
another language, start the two programs. The Go page also says how to find the payer,
the height and the momentum of a payment, what to compare, and what a missing producer
schedule permits.

For recent payments, let [`watch`](public-go-api.md#open-the-state-of-watch) maintain
the state. The example below checks the payment of 41 ZNN from the README. Its first
three steps [there](../README.md#try-it-against-live-mainnet) make the two files that
this command turns into a state:

```sh
cp /tmp/anchor.json .
zenon-spv verify-headers --genesis-config anchor.json --retain-headers 4096 \
  --state state.json /tmp/bundle.json
```

This Python program needs only the standard library:

```python
import json, subprocess, tempfile

NODES = "https://my.hc1node.com:35997,https://node.zenonhub.io:35997"
SETTINGS = ["--genesis-config", "anchor.json"]


def raw(text):
    """The bytes of a z1... or zts1... text in hexadecimal, as in a bundle."""
    values = ["qpzry9x8gf2tvdw0s3jn54khce6mua7l".index(c) for c in text.split("1", 1)[1][:-6]]
    bits = "".join(f"{value:05b}" for value in values)
    return f"{int(bits, 2):0{len(bits) // 4}x}"


def payment(payer, height, momentum):
    """The verified block, or None if it is not confirmed deeply enough yet."""
    with tempfile.TemporaryDirectory() as folder:  # each check needs a file of its own
        bundle = folder + "/bundle.json"
        subprocess.run(["fetch-bundle", "--peers", NODES, *SETTINGS, "--proof-only", "--height", str(momentum),
                        "--count", "1", "--segments", f"{payer}:{height}", "--out", bundle], check=True)
        check = subprocess.run(["zenon-spv", "verify-segment", "--retained-only", "--state", "state.json", *SETTINGS,
                                "--retain-headers", "4096", "--json", bundle], capture_output=True, text=True)
        if check.returncode == 0:
            with open(bundle) as file:
                return json.load(file)["segments"][0]["blocks"][0]
    report = json.loads(check.stdout)
    reasons = [row["reason"] for row in report["results"]]
    # Too few momentums follow the payment, or the state has not reached it yet.
    if reasons == ["ReasonInsufficientFinality"] or (
            reasons == ["ReasonHeightOutOfWindow"] and momentum > report["verification_tip"]["height"]):
        return None
    raise RuntimeError(f"exit {check.returncode}: {reasons} {report['error']}")


block = payment("z1qz3n2ezt9uxk2zeus3sy550tyr8la4vhgfq48v", 771, 1000344)
if block is None:
    print("wait")
elif (block["blockType"] == 2 and block["toAddress"] == raw("z1qzlytaqdahg5t02nz5096frflfv7dm3y7yxmg7")
        and block["tokenStandard"] == raw("zts1znnxxxxxxxxxxxxx9z4ulx") and block["amount"] >= 41 * 10**8):
    print("paid by block", block["hash"])
else:
    print("another block")
```

The JSON report names the address, height and hash of the accepted block, but not its
recipient and amount. The program reads them from the bundle that its own `fetch-bundle`
wrote and `zenon-spv` accepted. This is safe under two conditions:

- Each check has a file of its own. With a shared name, another check could replace the
  file after the verification and before the program reads it.
- The bundle comes from your own `fetch-bundle`. A bundle that someone else made can
  contain a name twice, and two JSON parsers can then see different values.

## Checks and outcomes

The normal bounded loader rechecks the state file's supported layouts, header
hashes and signatures, contiguous links, anchor/profile binding, and applicable
checkpoints. Required producer schedules reauthorize the retained window.
The query then applies the normal membership, account-block, depth, and resource
checks using that state. It cannot authenticate the origin of the local file;
protect its provenance as described in [the verified state API](verified-state-api.md).

| Input or result | Behavior |
| --- | --- |
| Flag omitted or explicitly false | Existing header-extension behavior; empty headers refuse. |
| Flag on `verify-headers`, or no `--state` | Usage error, exit 64, before loading configuration or evidence. |
| Nonempty bundle headers | Usage error, exit 64; supplied headers are never silently ignored. |
| Missing or valid-but-empty state | REFUSED / `ReasonMissingEvidence`, exit 2; no file is created. |
| Corrupt state or anchor/profile mismatch | Load error, exit 70; no proof is evaluated. |
| Missing producer coverage / unauthorized producer | REFUSED / REJECT with the existing reason, exit 2 / 1. |
| Target outside the retained window or lacking strict-past depth | REFUSED with the existing window/depth reason, exit 2. |
| Valid content or account evidence | Bounded ACCEPT, exit 0; state remains unchanged. |
| State-value proof | Still has no accepting implementation. |

Output starts with `retained_state: height=... hash=...` and `state_trust`.
These identify the window and its external assumptions; they are not a new
header-extension ACCEPT. Individual proof results carry their own `Proven`,
`NotProven`, and `TrustAssumptions` fields. Accepted queries retain
`TRUST_CONFIGURED_ANCHOR` and `TRUST_PERSISTED_STATE`, plus any configured
external profile/schedule assumptions. `--show-context` reports the captured
settings without private audit metadata.

## Operational limits

Queries use the file snapshot they loaded and make no RPC calls. The reported
tip does not establish that the snapshot is current, canonical, or final.
Increasing `--window` can cause a previously usable proof to refuse; it does
not recover evicted headers. Account inclusion does not prove a balance or
contract execution. Refresh state separately with verified header extensions
or `watch` when the application needs a later window.

The query does not acquire a writer role or save a truncated window back to
disk. It leaves file bytes, permissions, modification time, and file identity
unchanged. Local file provenance and concurrent state publishers remain the
operator's responsibility; this mode adds no cross-process locking.

Tests use the pinned node-derived contract corpus for accepting commitment and
embedded-account queries, including profile and schedule checks. Negative cases
cover unavailable/empty/corrupt state, invalid mode combinations, supplied headers,
wrong chain/anchor, profile downgrade, producer gaps, insufficient depth,
evicted targets, missing/tampered proofs, evidence budgets, and overwritten header
arrays. A separate decoder fuzz oracle checks aliases against standard decoding
and rejects repeated known fields without partially changing the receiver. Read-only files
and metadata checks ensure both successful and failed queries avoid persistence.
The evidence is synthetic; no public node or VM execution is involved.
