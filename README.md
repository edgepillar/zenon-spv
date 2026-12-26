# zenon-spv

A resource-bounded SPV (Simplified Payment Verifier) for the Zenon Network of Momentum.
It lets a program check that a payment was confirmed, without running a full node.

`fetch-bundle` downloads headers and proofs from public Zenon nodes, and `zenon-spv`
checks them offline. A *momentum* is a block of the main chain. An *account block* is
an entry in an account's own chain, and a momentum lists the account blocks that it
confirms. A result of `ACCEPT` covers only what it lists under `proven`. It says
nothing about balances or finality.

**New here?** The [quickstart](#quickstart) takes a few minutes and ends with
[a real payment](#try-it-against-live-mainnet). [Start here](docs/README.md#start-here)
shows the shortest way to use the programs in your own, or to check the release.

This module is the implementation. The [verification contract](docs/verification-contract.md) defines current guarantees; the sibling [`zenon-spv-vault`](https://github.com/0x3639/zenon-spv-vault) provides design history and upstream context. See the [development roadmap](docs/native-roadmap.md) for the staged product and research tracks.

The native verifier checks offline v1/v2 header and account-block inclusion.
Its `v0.1.0-rc3` read-only inclusion preview is a
[GitHub pre-release](https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc3)
with executables for Linux, macOS and Windows on amd64 and for Linux on arm64, and a
Sigstore [attestation](docs/release-attestations.md); see [status](docs/STATUS.md). A
hostile node can make it [use much memory](docs/SECURITY.md#supported-versions), so use
nodes that you trust not to attack you until the next release.
Zeno, state-root and node research is collected under
[Research and experimental tracks](#research-and-experimental-tracks).

## Status

The native verifier's main surfaces are:

- **`verify-headers`** — header-chain integrity, signatures, linkage, increasing heights and times, policy window (`Policy.W`), embedded mainnet checkpoints.
- **`verify-commitment`** — account-header inclusion under `MomentumContent.Hash` via flat sorted-content evidence (O(m) bandwidth in the supported native inclusion path).
- **`verify-segment`** — per-block hash recompute, Ed25519 signature, account-chain linkage, F1 `PubKeyToAddress` binding, commitment lookup.
- **`verify-state-value`** — wire envelope + verifier skeleton for state-value proofs. **Refused by design** for every `StateCommitmentKind` today: supported native v1/v2 profiles have no accepted state-root path in this production command. The separate experimental [owned-v3 header path](docs/experimental-v3-owned-state.md) and [typed-query CLI](docs/experimental-batch-entry-cli.md) are implemented under explicit local profiles and context pins; selected-network qualification remains open. See the [historical native audit](docs/state-commitment-audit.md) and [typed-state plan](docs/typed-state-roadmap.md).
- **`watch`** — stateful service that ticks against live peers at the chain's natural cadence; saves `HeaderState` before reporting ACCEPT and stops after repeated save failures.

Plus:

- **Verified state API** with immutable retained headers, captured policy, and explicit trusted-local resume; used by the CLI and watch. See [`docs/verified-state-api.md`](docs/verified-state-api.md).
- **Multi-peer JSON-RPC fetcher** with k-of-n agreement (`internal/fetch`, `cmd/fetch-bundle`).
- **Structured Result envelope** — every ACCEPT/REJECT/REFUSED carries machine-readable `proven:` / `not_proven:` / `trust_assumptions:` lists, so integrators can programmatically distinguish "this happened" from "I know the canonical chain state."
- **Trust-anchor tooling** — embedded mainnet genesis trust root, multi-peer genesis envelope cross-check against an expected pin (`tools/verify-mainnet-genesis`), checkpoint derivation (`tools/derive-checkpoints`), producer-schedule derivation (`tools/derive-producer-schedule`). See the [genesis observation boundary](docs/genesis-cross-check.md); matching peer envelopes do not authenticate the anchor's provenance.

This is **not a full Zenon light client.** See [`docs/trust-model.md`](docs/trust-model.md) for what each ACCEPT actually proves and [`docs/conformance.md`](docs/conformance.md) for the implementation matrix against the spec.

**Momentum layouts v1 and v2 are supported.** Verification of v2 requires an explicit `--protocol-profile` bound to the configured checkpoint and a height range. Without a profile, verification remains v1-only and makes no activation claim. The profile is an operator attestation, not independent proof of network activation. See [`docs/header-versions.md`](docs/header-versions.md).

## What it does NOT do

| Capability | Status |
|---|---|
| **State-value verification** (balance or typed state at H) | **Refused by design.** Supported native profiles have no accepted state-root path. Experimental v3 preparation does not enable `STATE_VALUE_INCLUSION`. |
| **Producer-set authorization by default** | Opt-in via `--schedule <path>` (operator-attested per-momentum schedule). Without it: tier-1 caveat ("not enforced"). A schedule cannot cover new momentums. For these, `--known-producers` accepts a block only if [known producers](docs/producer-set-verification.md#11-known-producers) support its momentum. |
| **Chain-derived producer-set transitions** | Deferred; the release-time operator-attested schedule is the bridge available today. |
| **libp2p / WebRTC peer transport** | Current transport is HTTPS JSON-RPC. |
| **Sentinel/Sentry attestation as state proof** | Possible future track. If pursued, lands as a distinct mode with its own `Guarantee` value, never under `STATE_VALUE_INCLUSION`. See [`docs/sentry-sentinel-role.md`](docs/sentry-sentinel-role.md). |

Every ACCEPT carries a machine-readable trust audit + a human-readable caveat. See the bounded-verification frame at `zenon-spv-vault/spec/architecture/bounded-verification-boundaries.md` for the formal G1–G3 guarantees and NG1–NG6 non-guarantees this verifier inherits.

## Go integration

Import `github.com/edgepillar/zenon-spv` as package `spv` for offline native
v1/v2 header and account inclusion checks, for example to
[check a payment](docs/public-go-api.md#check-a-payment). [Accept
payments](docs/accept-payments.md) is a guide for programs in any language. The `v0.1.0-rc3`
pre-release pins the released source:

```bash
go get github.com/edgepillar/zenon-spv@v0.1.0-rc3
```

Run the example from this checkout:

```bash
go run ./examples/verify-bundle
```

The example uses a pinned mixed-version fixture and compares the accepted
block and committing momentum with the consumer's expected identities.
See the [public Go API](docs/public-go-api.md) for trust inputs and checkpoint
reuse, and the [bundle format](docs/fetch-bundle.md#bundle-format).

## Build

```bash
make build
```

This builds `./zenon-spv` and `./fetch-bundle`. Other targets:

| Command | Purpose |
|---|---|
| `make test-fast` | short Go suite across the native core packages |
| `make test` | full test suite |
| `make bench` | repeated local verification benchmarks |
| `make vet` | `go vet` |
| `make lint` | golangci-lint v2.16.0 |
| `make cover` | coverage report |

Requires Go 1.25+; CI and the native preview build with Go 1.27.5. Use `GOWORK=off` to build this repository independently of an ambient Go workspace.

### Fast local tests

`make test-fast` runs `go test -short -count=1 -timeout=2m . ./cmd/... ./internal/... ./examples/...`
with the standalone module settings. The root package, both commands, all
internal packages and the example build are included. Go discovers tests
within those packages, including the RPC, sync, state lock and L2 storage
tests. Go reuses compiled packages and runs the tests on every invocation.

Use `make test-fast PYTHON=python` when the interpreter is named `python`,
or run `python3 -I -B tools/test-fast.py` directly. The wrapper disables
ambient Go workspace and flag configuration to keep test discovery consistent.
Compiled CLI conformance tests that build fresh process binaries defer to
the full Go suite. Run `make test` for that suite and use the hosted workflows
for source-bound platform, race, resource and recorded-oracle qualification.
The full suite took 3 to 8 minutes on six Apple M2 cores, depending on other work.
Without Make, run `go test -timeout=30m ./...`. On a slow or busy computer
`internal/conformance` exceeds Go's default limit of 10 minutes for one package, and
the run ends with `panic: test timed out` although no test failed.

Fuzz targets run weekly in CI, and `make fuzz` runs them all locally;
[fuzzing](docs/fuzzing.md) explains the options and how to reproduce a
failing input.

## Quickstart

Get the programs in one of three ways. The last line of each block puts them into `PATH`
for this terminal. The commands in the guides need that.

**Download them** from the
[pre-release](https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc3). It has files
for Linux, macOS and Windows on amd64 and for Linux on arm64. On Linux and macOS, enter your
system in the first line: `linux-amd64`, `linux-arm64` or `darwin-amd64`. The check must
print `OK`:

```sh
NAME=zenon-spv-v0.1.0-rc3-linux-amd64
URL=https://github.com/edgepillar/zenon-spv/releases/download/v0.1.0-rc3
curl -fL --remote-name-all "$URL/$NAME.tar.gz" "$URL/SHA256SUMS"
grep "$NAME" SHA256SUMS | (sha256sum -c 2> /dev/null || shasum -a 256 -c) \
  && tar -xf "$NAME.tar.gz"
export PATH="$PWD/$NAME:$PATH"
```

On Windows unpack the zip file and add its folder to `Path`. Most commands on these pages
need a Unix shell such as Git Bash. On macOS do not download the archive [with a
browser](docs/release-attestations.md#download-on-macos).

**Or install them with Go.** This also gives native programs on Apple Silicon. Go checks the
source against its public checksum database:

```sh
go install github.com/edgepillar/zenon-spv/cmd/zenon-spv@v0.1.0-rc3
go install github.com/edgepillar/zenon-spv/cmd/fetch-bundle@v0.1.0-rc3
export PATH="$(go env GOPATH)/bin:$PATH"
```

The other released programs are below `tools/`, for example
`github.com/edgepillar/zenon-spv/tools/observe-block@v0.1.0-rc3`.

**Or build them from a checkout,** to work on the source:

```sh
go build -o zenon-spv ./cmd/zenon-spv
go build -o fetch-bundle ./cmd/fetch-bundle
export PATH="$PWD:$PATH"
```

`zenon-spv version` shows which program you use.

First run a smoke test with recorded data. It needs a checkout but no network. Without a
checkout, go on with the [live example](#try-it-against-live-mainnet):

```bash
zenon-spv verify-headers \
  --genesis-config internal/testdata/genesis_test.json \
  internal/testdata/headers_valid.json
```

Expected output:

```
ACCEPT ReasonOK
proven:
  - HEADER_CHAIN_INTEGRITY
  - SIGNATURE_AUTHENTICITY
not_proven:
  - CONTENT_INCLUSION
  - CANONICALITY
  - STATE_TRANSITION
  - PRODUCER_AUTHORIZATION
trust_assumptions:
  - TRUST_CONFIGURED_ANCHOR
CAVEAT: producer-set authorization is not enforced. ACCEPT means local consistency
under the configured trust root and checkpoints, not full Zenon chain validity. ...
```

A mainnet bundle also lists `TRUST_CHECKPOINT_ANCHOR`. The test data above uses
another chain ID, and only mainnet has embedded checkpoints.

Exit codes of `zenon-spv`: **0** = ACCEPT, **1** = REJECT, **2** = REFUSED. Two more mean
that there is no result: **64** for wrong options, and **70** for an operational failure
such as an unreadable file. `fetch-bundle` gives no verdict. It exits with 1 after any
failure, for example when a node does not answer.

Exit code 0 establishes only the guarantees listed under `proven:`. Without
`--schedule`, PRODUCER_AUTHORIZATION stays unproven, and no mode proves
CANONICALITY.

`zenon-spv help` prints all commands and options.

## Try it against live mainnet

`fetch-bundle` collects headers and a proof from two public nodes, and `zenon-spv`
verifies them offline. This example checks a payment of 41 ZNN from March 2022. It takes
a few seconds:

```bash
ADDR=z1qz3n2ezt9uxk2zeus3sy550tyr8la4vhgfq48v HEIGHT=771
PEERS=https://my.hc1node.com:35997,https://node.zenonhub.io:35997
```

**Step 1.** Choose the starting point. This momentum is one of the checkpoints that
are built into the program, so it does not come from a node.
`zenon-spv inspect-config --json` lists them:

```bash
START=1000000
echo "{\"chain_id\": 1, \"height\": $START, \"header_hash\":
  \"9ac060c14855568922a877853ee347fcd68f42d354545919869d742d9f79b7f7\"}" > /tmp/anchor.json
```

**Step 2.** Ask a node which momentum confirmed the block. This only locates the
momentum and proves nothing:

```bash
MOMENTUM=$(curl -sS -H 'content-type: application/json' "${PEERS%%,*}" \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ledger.getAccountBlocksByHeight\",\"params\":[\"$ADDR\",$HEIGHT,1]}" \
  | python3 -c "import json,sys; print(json.load(sys.stdin)['result']['list'][0]['confirmationDetail']['momentumHeight'])")
echo "confirmed by momentum $MOMENTUM"
```

**Step 3.** Fetch the headers and the proof that both nodes agree on. The headers start
right after the starting point. The verifier needs six of them after the momentum of
the block, the default of `Policy.W`:

```bash
fetch-bundle --peers "$PEERS" --genesis-config /tmp/anchor.json \
  --height $((MOMENTUM + 6)) --count $((MOMENTUM + 6 - START)) \
  --segments "$ADDR:$HEIGHT" --out /tmp/bundle.json
```

**Step 4.** Verify it offline. `verify-segment` checks the headers, the proof that the
momentum lists the block, and the block itself. `--show-blocks` adds the fields of the
block:

```bash
zenon-spv verify-segment --show-blocks --genesis-config /tmp/anchor.json /tmp/bundle.json
```

A successful run prints `ACCEPT ReasonOK` twice, for the headers and for the block.
The block has `CONTENT_INCLUSION` and `SIGNATURE_AUTHENTICITY` in `proven:`. Its fields
follow below `block:`, with an `amount` of 4100000000. ZNN has 8 decimals, so these are
41 ZNN. The last line but one shows the time of the momentum, 23 March 2022.

So the block belongs to a chain of signed momentums that begins at the checkpoint. The
output also says what is not proven. Above all, nobody checked who was allowed to
produce these momentums, because that needs a
[producer schedule](docs/producer-set-verification.md).

[Accept payments](docs/accept-payments.md) shows a complete program for a shop.

For a recent block, let `watch` follow the chain [from the latest
checkpoint](docs/anchor-configuration.md#start-from-a-built-in-checkpoint). A quick test
can also take its starting point from the nodes. Replace `--genesis-config
/tmp/anchor.json` in Step 3 with `--checkpoint /tmp/anchor.json`, and the count with 7.
This shows only that the data of the nodes is consistent. See
[bundle fetching](docs/fetch-bundle.md) for peer selection and input limits.

To check several blocks in a larger range, add `--retain-headers` to Step 4 with a number
above `--count`, for example 1024. By default the verifier keeps seven headers, and
a block in an older momentum returns `REFUSED ReasonHeightOutOfWindow`.

Verification cost depends on the selected input, retained history and host.
Use the [native verification benchmarks](docs/native-benchmarks.md) for
repeatable local workloads and the [selected-height observer resource
observations](docs/selected-observer-resources.md) for a measured
collector/verifier/consumer workflow. Each guide records its measurement
boundary and source context.

## Operator workflows

Record the running tools' build metadata without loading state or contacting
peers:

```sh
zenon-spv version --json
fetch-bundle version --json
```

See [build identity](docs/build-identity.md) for unknown source metadata,
modified builds, and the distinction from an authenticated binary digest.

Run the selected offline pilot and record its source, tested executable
hashes, scenario results, and skipped checks. It takes a few minutes and prints
nothing meanwhile:

```sh
go run ./tools/offline-pilot > ../offline-pilot.json
```

This uses synthetic fixtures and loopback RPC. See [offline pilot](docs/offline-pilot.md)
for cached-dependency prerequisites, report interpretation, and native CI artifacts.
For the exact ordinary executables used by that run, see
[tested candidate artifacts](docs/candidate-artifacts.md) and their independent
archive/pin checker. These packages prepare review and retain the pilot's
synthetic evidence limits.

For a complete read-only operator run, follow the [operator workflow](docs/operator-pilot.md).
It records explicit trust settings and build identity, initializes protected
state, runs bounded watch/restart, and verifies collected evidence locally.
To try it on live mainnet data first, start with its
[trial inputs](docs/operator-pilot.md#trial-inputs-from-public-nodes).
The [block observer](docs/block-observer.md#collect-and-observe-from-one-explicit-rpc)
can collect proof-only evidence from one explicit RPC and run the retained-only
verifier and query consumer in the same invocation, with pinned child binaries
and unchanged local state.
For separate application exits, finite private-file metadata samples and an
explicit post-exit directory check, follow the
[consumer resource observation guide](docs/consumer-resource-observation.md).
It links the existing resource reports and keeps fixed replay observations
separate from consumer budgets and network qualification.
Use `inspect-config --json` to review settings and `--expect-context <64-hex>`
to require the same configuration on later verification, inspection, and watch
commands. With known producers, `watch` and `verify-headers` need a pin of their own,
because they do not take that option. A matching fingerprint is configuration consistency, not independent
authentication of the anchor, profile, schedule, peers, or binary.

After a run with `--state state.json`, inspect this trusted local state without a
bundle or RPC refresh:

```sh
zenon-spv inspect-state --state state.json --json
```

Supply the matching anchor/profile for non-default state. See
[state inspection](docs/state-inspection.md) for effective window/depth ranges
and the distinction between successful inspection and proof verification.
`tip_timestamp_unix` is the time of the tip. It tells whether `watch` still follows the
chain.

## Subcommand cheatsheet

Each verification command reads a HeaderBundle JSON and checks the evidence
relevant to that command. Proof commands normally extend the header chain first;
`--retained-only` selects an existing trusted local window instead.

| Subcommand | Verifies | Returns ACCEPT when |
|---|---|---|
| `verify-headers` | Headers' linkage, times, hashes, signatures, checkpoint matches | The bundle's header chain is internally consistent against the genesis trust root. |
| `verify-commitment` | Every supplied commitment against a retained momentum's `ContentHash` and depth policy | The target account-header triple is included under the content hash of that trusted header view. |
| `verify-segment` | Block hashes, user signatures, account linkage, and matching commitment candidates for each segment block | The implemented block and inclusion checks pass under the trusted header view; embedded blocks do not gain an account-signature guarantee. |
| `verify-state-value` | Context and structural checks on each `StateValueProof` | **Never** today. Unsupported commitment kinds refuse; malformed or invalid input can fail earlier checks. |
| `watch` | Streams new momentums from peers and verifies them at the chain's natural cadence | ACCEPT is logged only after a successful state save. Three consecutive save failures stop the service. SIGINT/SIGTERM exits cleanly. If a blocked output reader delays the exit, a second signal ends the process. |

Optional flags shared across all verify-* subcommands:

- `--window {low|medium|high}` — retained-window depth `W`. low=6, medium=60,
  high=360. Default `low`; names are case sensitive. Empty or unknown values
  fail with exit 64 instead of selecting a lower depth. A node replaces up to 30 of
  its momentums with a longer branch, so select `medium` or `high` when a block has to be
  permanent. No depth is a consensus finality certificate.
- `--retain-headers <K>` — number of verified headers to keep, `W < K <= 4096`. The
  default is `W+1`, so only the momentum exactly `W` below the last header can be
  checked. See [retention policy](docs/retention-policy.md).
- `--genesis-config <path>` — override the embedded mainnet anchor with a strict,
  bounded JSON file. Custom networks require this file or a complete anchor
  environment override; see [anchor configuration](docs/anchor-configuration.md).
- `--state <path>` — persist `HeaderState` across runs. Stateful writers hold
  an exclusive OS lock; competing writers exit 70. See
  [writer ownership](docs/state-writer-locks.md) for companion-file/path rules.
  Saved headers keep the trust of the run that accepted them: without
  `--schedule` that is local consistency under the anchor. A later
  `--retained-only` query inherits it unless it passes `--schedule`, which
  reauthorizes the retained window.
- `--schedule <path>` — load an operator-attested per-momentum producer schedule (tier-2 caveat).
- `--known-producers <path>` and `--min-known-producers <N>` — for the proof commands only:
  accept a block only in a momentum that N producers of this list support (default 10), so
  that nodes cannot make it up. See
  [known producers](docs/producer-set-verification.md#11-known-producers).
- `--show-context` — print captured verification settings with a reproducible
  fingerprint, excluding private audit metadata. Also available on `watch`;
  see [`verification context`](docs/verification-context.md).
- `--json` — emit one versioned report with per-proof outcomes, guarantees,
  captured settings, and separate persistence/error fields. Check the process
  exit code as well as the report; see [verification reports](docs/verification-reports.md).

Proof commands also accept `--retained-only --state <path>` for queries against
a nonempty trusted local state. The bundle must contain no headers. The query
revalidates the state, applies the usual proof checks, and never rewrites it.
See [retained state queries](docs/retained-state-queries.md) for outcomes and
the distinction between a retained view and current network state.

`fetch-bundle --proof-only` produces these query bundles directly for requested
commitment addresses or account segments, without exporting headers or a
checkpoint. Select a range covered by the retained state and run the verifier
after collection; see [proof-only fetching](docs/fetch-bundle.md#evidence-for-an-existing-retained-window).

Place all verify-* flags before the bundle path. `watch` accepts no positional
arguments; extra arguments fail before loading configuration or starting RPC.

`watch --json` streams versioned JSON Lines events to stdout, with captured
settings, explicit trust inputs, and separate verification and persistence
results. A caught-up event does not claim fresh header verification. See
[watch events](docs/watch-events.md) for the schema and delivery boundaries.

`watch --once` performs one bounded synchronization step and returns its outcome:
0 after saving accepted state, 1 for rejected evidence, 2 for insufficient
evidence, or 70 for an operational failure. It works with `--json` and releases
the writer lock before exiting. A successful step can leave more headers to
fetch; see [single-step watch](docs/watch-persistence.md#single-step-watch).

## What ACCEPT actually proves

Every ACCEPT result carries machine-readable lists:

```
proven:                    ← what this verifier path actually established
  - CONTENT_INCLUSION       (the AccountHeader was in MomentumContent)
  - SIGNATURE_AUTHENTICITY  (Ed25519 over the block hash)
not_proven:                ← what this path DELIBERATELY does not claim
  - CANONICALITY            (we saw one chain view; might not be canonical)
  - STATE_TRANSITION        (we did not replay state effects)
  - PRODUCER_AUTHORIZATION  (with --schedule, proved in the parent `headers:` block)
  - HEADER_CHAIN_INTEGRITY  (proved in the parent `headers:` block)
trust_assumptions:         ← external dependencies of this verdict
  - TRUST_RETAINED_WINDOW_DEPTH
  - TRUST_CONFIGURED_ANCHOR
```

Integrators must check the guarantees they require in `proven:` and the external trust assumptions they accept. An ACCEPT verdict or an operator-attested producer schedule alone does not establish canonicality or finality for irreversible settlement. See the [`verification contract`](docs/verification-contract.md) for the current integration boundary and [`trust model`](docs/trust-model.md) for the full taxonomy.

## Research and experimental tracks

Zeno BatchEntry queries, state-root research, ledger tooling and node
experiments are separate from the native v1/v2 read-only inclusion preview.
They do not change its guarantees, and production `STATE_VALUE_INCLUSION`
remains refused. [Research and experimental tracks](docs/research-tracks.md)
lists each track and its open gates.

## Layout

```
spv.go                      # Public Go API (package spv); see docs/public-go-api.md
cmd/
  zenon-spv/                # CLI: verify-headers, verify-commitment, verify-segment,
                            #      verify-state-value, watch
  fetch-bundle/             # multi-peer fetch utility (writes HeaderBundle JSON)
internal/
  chain/                    # Header, AccountBlock, AccountHeader, Address, Hash
  verify/                   # Verifier core: header/commitment/segment/state_value,
                            #                policy, caveats, guarantees envelope
  proof/                    # Wire format (HeaderBundle JSON; StateValueProof envelope;
                            #              ADR 0001 for the future protobuf3 form)
  fetch/                    # JSON-RPC client + MultiClient (k-of-n agreement)
  syncer/                   # Stateful watch loop, persist-before-advance invariant
  statelock/                # Exclusive writer lock for a trusted state path
  buildinfo/                # Privacy-filtered build identity for `version`
  conformance/              # Compiled-CLI and recorded-corpus conformance tests
  bitcoin/                  # Experimental offline Bitcoin header and tx binding;
                            #   not linked into any executable
  testdata/                 # Deterministic fixtures (headers_valid.json, etc.)
examples/
  verify-bundle/            # Offline fixture inclusion through the public Go API
  verify-header-archive/    # Batched header-archive replay with a saved checkpoint
tools/
  derive-checkpoints/       # Generate checkpoint commitment evidence
  derive-producer-schedule/ # Derive a per-momentum producer schedule from peer quorum
  verify-mainnet-genesis/   # Cross-check recomputed genesis envelopes against an expected pin
  offline-pilot/            # Source-bound synthetic pilot and tested binary report
  observe-block/            # Read-only proof collection and retained-state observation
  consume-query-report/     # Consume a query report under explicit local expectations
docs/                       # Repo-local docs (spec and ADRs live in the vault)
```

## Documentation

See [`docs/README.md`](docs/README.md) for the full index. Start here:

- [`docs/architecture.md`](docs/architecture.md) — shipped components and roadmap.
- [`docs/trust-model.md`](docs/trust-model.md) — what each ACCEPT does and does not prove.
- [`docs/verification-contract.md`](docs/verification-contract.md) — native-client trust inputs, result interpretation, and next acceptance gates.
- [`docs/verified-state-api.md`](docs/verified-state-api.md) — owned verification state, query policy, persistence, and trust boundaries.
- [`docs/conformance.md`](docs/conformance.md) — spec conformance + known gaps.
- [`docs/state-commitment-audit.md`](docs/state-commitment-audit.md) — source-cited audit of what go-zenon authenticates (and the external dependencies that would unblock balance proofs).
- [`docs/sentry-sentinel-role.md`](docs/sentry-sentinel-role.md) — proof-availability vs. proof-authority boundary.

### Design decisions (ADRs in the vault)

The repo-local docs above are operator-facing; the vault holds the
design rationale and rejected-alternatives history. Most useful when
asking "why did the SPV do X this way, and what did the maintainer
already rule out?":

- [`decisions/0001-proof-serialization.md`](https://github.com/0x3639/zenon-spv-vault/blob/main/decisions/0001-proof-serialization.md) — wire format (JSON shipped, protobuf reserved).
- [`decisions/0002-genesis-trust-anchor.md`](https://github.com/0x3639/zenon-spv-vault/blob/main/decisions/0002-genesis-trust-anchor.md) — historical genesis-anchor rationale.
- [`decisions/0003-checkpoint-policy.md`](https://github.com/0x3639/zenon-spv-vault/blob/main/decisions/0003-checkpoint-policy.md) — embedded checkpoint list (long-range-attack defense).
- [`decisions/0004-producer-set-quorum-check.md`](https://github.com/0x3639/zenon-spv-vault/blob/main/decisions/0004-producer-set-quorum-check.md) — original producer-set design (superseded by 0005).
- [`decisions/0005-producer-schedule-shipped.md`](https://github.com/0x3639/zenon-spv-vault/blob/main/decisions/0005-producer-schedule-shipped.md) — opt-in tier-2 `--schedule` as actually built.
- [`decisions/0006-explicit-guarantees-envelope.md`](https://github.com/0x3639/zenon-spv-vault/blob/main/decisions/0006-explicit-guarantees-envelope.md) — `Result.{Proven, NotProven, TrustAssumptions}`.
- [`decisions/0007-state-value-refused-by-design.md`](https://github.com/0x3639/zenon-spv-vault/blob/main/decisions/0007-state-value-refused-by-design.md) — why `verify-state-value` REFUSEs every kind today.
- [`decisions/0008-sentry-sentinel-role-boundary.md`](https://github.com/0x3639/zenon-spv-vault/blob/main/decisions/0008-sentry-sentinel-role-boundary.md) — proof-availability vs proof-authority.
- [`decisions/0009-resource-bounds-policy.md`](https://github.com/0x3639/zenon-spv-vault/blob/main/decisions/0009-resource-bounds-policy.md) — `Policy.Max*` defaults that enforce G3.

## License

The Go verifier under `cmd/` and `internal/`, the public Go API in `spv.go`,
and the programs under `examples/` are covered by the root [MIT license](LICENSE).
The same license covers the native helper executables built from
`tools/derive-checkpoints`, `tools/derive-producer-schedule`,
`tools/verify-mainnet-genesis`, `tools/consume-query-report` and
`tools/observe-block`. Their files carry no SPDX header and were added while
the root license covered the whole repository.

Other research and qualification tools under `tools/` include `GPL-3.0-only`
files. Individual SPDX headers identify their licenses. The
[exporter notices](tools/ledger-export/THIRD_PARTY_NOTICES) and
[transport notices](tools/ledger-transport/THIRD_PARTY_NOTICES) record the
terms for those packages.

The seven native executables statically link the Go standard library and
runtime, and the Windows `zenon-spv` executable also links `golang.org/x/sys`.
Distribute [`THIRD_PARTY_NOTICES`](THIRD_PARTY_NOTICES) and `LICENSE` with
them.

## See also

- Vault: [`zenon-spv-vault`](https://github.com/0x3639/zenon-spv-vault) — spec, notes, ADRs.
- Historical vault go-zenon reference: `667a69d9e9a418edf7580b08492ba5dcb9efd63a` (per `zenon-spv-vault/reference/CLAUDE.md`). Current selected source cohorts are listed in the [typed-state plan](docs/typed-state-roadmap.md); frozen reviews and older experiments retain their own pins.
- [`znn-sdk-go`](https://github.com/0x3639/znn-sdk-go)
