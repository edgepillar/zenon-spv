# Anchor configuration

Every `verify-*` command and `watch` selects its starting trust root in this order:

1. An explicit `--genesis-config <path>` overrides the environment completely.
   An unreadable or invalid file fails startup; it never falls back to the
   environment or the embedded mainnet anchor.
2. Without that flag, setting any of `ZENON_SPV_GENESIS_HASH`,
   `ZENON_SPV_CHAIN_ID`, or `ZENON_SPV_GENESIS_HEIGHT` selects an environment
   override. All three must be present and nonempty after trimming surrounding
   whitespace. A variable set to an empty string still selects this mode.
3. Only when no anchor file is selected and all three variables are unset does
   the CLI use the embedded mainnet anchor.

## Start from a built-in checkpoint

The programs contain the hashes of a few mainnet momentums, so an anchor from this
list does not come from a node. These commands use the latest one. They need `jq` and
the two programs of `make build`:

```bash
DIR=$HOME/zenon-spv-state PEERS=https://my.hc1node.com:35997,https://node.zenonhub.io:35997
mkdir -p "$DIR"
[ -e "$DIR/anchor.json" ] || ./zenon-spv inspect-config --json | jq '.verification_context
  | {chain_id: .anchor.chain_id} + (.checkpoints | last)' > "$DIR/anchor.json"
START=$(jq .height "$DIR/anchor.json")
if [ -e "$DIR/state.json" ]; then
  START=$(./zenon-spv inspect-state --genesis-config "$DIR/anchor.json" \
    --retain-headers 4096 --state "$DIR/state.json" --json | jq .retained_window.tip.height)
fi
TIP=$(curl -sS -H 'content-type: application/json' "${PEERS%%,*}" \
  -d '{"jsonrpc":"2.0","id":1,"method":"ledger.getFrontierMomentum","params":[]}' \
  | jq .result.height)
```

Now verify every momentum up to the present, in steps of 100,000. In December 2026 a step
loaded about 110 MB from the two nodes and took about half a minute. The way from the
checkpoint at 13,000,000 has 19 steps, so it takes about ten minutes and 2 GB:

```bash
while [ "$START" -lt $((TIP - 20)) ]; do
  COUNT=$((TIP - 10 - START))
  if [ "$COUNT" -gt 100000 ]; then COUNT=100000; fi
  ./fetch-bundle --peers "$PEERS" --genesis-config "$DIR/anchor.json" --timeout 5m \
    --height $((START + COUNT)) --count "$COUNT" --out "$DIR/headers.json" || break
  ./zenon-spv verify-headers --genesis-config "$DIR/anchor.json" --retain-headers 4096 \
    --state "$DIR/state.json" "$DIR/headers.json" > "$DIR/report.txt" \
    || { cat "$DIR/report.txt"; break; }
  START=$((START + COUNT))
  echo "verified up to $START of $TIP"
done
```

If a step fails, for example because a node does not answer, paste both blocks again. They
continue after the last verified step, also in a new terminal. Then let `watch` keep the
state up to date:

```bash
./zenon-spv watch --genesis-config "$DIR/anchor.json" --state "$DIR/state.json" \
  --retain-headers 4096 --peers "$PEERS"
```

To see later whether it still follows the chain, run this in another terminal, in the same
folder. The time of the `tip` is usually one to three minutes ago:

```bash
DIR=$HOME/zenon-spv-state
./zenon-spv inspect-state --genesis-config "$DIR/anchor.json" --state "$DIR/state.json" \
  --retain-headers 4096
```

The state keeps 4,096 headers, so blocks of at least the last eleven hours can be
checked. With the default only one momentum can be checked. Every later command that
uses this state needs `--retain-headers` too.

Every header after the checkpoint is checked for its hash, linkage and signature, but any
key can sign. After the newest built-in checkpoint, your nodes together could therefore
make up headers, with payments in them. Before you rely on a block, check it with
[`--known-producers`](producer-set-verification.md#11-known-producers). A
[producer schedule](producer-set-verification.md) also checks who was allowed to produce
each momentum, but only for a range that already exists.

## Start again from an older momentum

If the nodes have other momentums than the state, `watch` reports
`ReasonRetainedHeaderMismatch` or `ReasonBrokenLinkage`, and the state no longer changes.
Find out who is right. Compare the hash and height of the `tip` in `inspect-state` with an
explorer, or with a node that you do not use.

If the state is right, use other nodes. If it is wrong, then the network has replaced its
last momentums, or earlier nodes made some up. Make a new state with nodes that have the
right momentums. It begins at the oldest momentum of the old one:

```bash
DIR=$HOME/zenon-spv-state PEERS=https://my.hc1node.com:35997,https://node.zenonhub.io:35997
./zenon-spv inspect-state --state "$DIR/state.json" --genesis-config "$DIR/anchor.json" \
  --retain-headers 4096 --json \
  | jq '{chain_id: .verification_context.anchor.chain_id,
         height: .retained_window.oldest.height,
         header_hash: .retained_window.oldest.hash}' > "$DIR/anchor-new.json"
START=$(jq .height "$DIR/anchor-new.json")
./fetch-bundle --genesis-config "$DIR/anchor-new.json" --peers "$PEERS" \
  --height $((START + 10)) --count 10 --out "$DIR/headers-new.json"
./zenon-spv verify-headers --genesis-config "$DIR/anchor-new.json" --retain-headers 4096 \
  --state "$DIR/state-new.json" "$DIR/headers-new.json"
```

Then use `anchor-new.json` and `state-new.json` instead of the old files. `watch` catches
up in a few minutes, and the new state holds the same heights as the old one, now with the
right momentums. So the payments in them can still be checked.

If the nodes have another momentum even at the beginning of the state, `fetch-bundle` ends
with `fetched momentum disagrees with --genesis-config`. Then take an older copy of the
state, or [start from the checkpoint](#start-from-a-built-in-checkpoint) again.

An activation profile belongs to one anchor. For a state with a profile, use [the commands
that make a new one](header-versions.md#continue-after-a-network-starts-v2) too.

## File format

```json
{
  "chain_id": 3,
  "height": 100,
  "header_hash": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
}
```

This example is synthetic and is not a network checkpoint.

`LoadGenesisFromConfig` accepts at most 16 KiB, including whitespace. Both
the initial file-size check and the bounded read enforce the cap; a file that
grows after the size check cannot cause an unbounded read. The input must be
one JSON object with exactly the three fields shown. Field names are case
sensitive. Missing, null, duplicate, unknown, or trailing fields/data fail.
Escaped JSON spellings that decode to the same name count as duplicates.

`chain_id` and `height` must be unsigned 64-bit JSON integers; strings,
fractional numbers, exponents, negative values, and overflow fail. Height must
be positive. Explicit chain ID zero remains supported for custom networks.
`header_hash` must be a 64-character hexadecimal string encoding a nonzero
32-byte hash, optionally preceded by `0x`. Uppercase hexadecimal digits work.
The all-zero hash fails. Configured anchors are not restricted to height one.

## Environment format and migration

The same anchor requirements apply to environment overrides. Chain ID and
height use unsigned decimal integers; signs, prefixes, fractions, exponents,
trailing text, and overflow fail. Hash syntax matches the file format.
Leading and trailing whitespace is trimmed from all three values.

Earlier CLI versions silently chose mainnet if either hash or chain ID was
missing, parsed only the numeric prefix of some values, and defaulted a
missing height to zero. Partial overrides now fail. Configure all three
values explicitly, or unset all three to select the mainnet default. There
is no implicit height for a custom anchor.

Invalid anchor configuration exits with the existing startup-error code 70,
before reading proof evidence, loading or saving retained state, emitting a
verification context, or making watch RPC requests. This is a configuration
failure, not an evidence REJECT verdict. Invalid field values and unknown
field names are not echoed by the parser; ordinary file-access errors can
still include local paths.

## Trust boundary

These checks establish a bounded, unambiguous configuration, not the origin
or correctness of the selected anchor. Independently establish the network,
anchor height/hash, and provenance before using the result. A matching chain
ID or a hash supplied by an untrusted RPC peer is not network authentication.
`GenesisTrustRoot.Validate` checks only the nonzero hash and positive height;
it cannot determine whether struct fields were explicit in some prior input.
The nested anchor in a [protocol profile](header-versions.md) follows the same
strict field rules. Generic decoding of `GenesisTrustRoot` in other schemas
retains its existing behavior.
See the [verification contract](verification-contract.md) for the meaning of
ACCEPT and the remaining trust assumptions.
