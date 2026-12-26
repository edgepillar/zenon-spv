# Status

The selected owned experiment ran on 28 November 2026 at `c64f545`.
[PR #450](https://github.com/edgepillar/zenon-spv/pull/450) records that result.
Its Linux consumer and
parent oracle use the separately qualified source `58e03fa`. The frozen
native review candidate remains `6ecc231`: the human-review handoff for the
native v1/v2 core. The `v0.1.0-rc1` to `v0.1.0-rc4` preview sources below are later
revisions; their paragraphs list what changed since `afdac3b` and since the release
before. [Source and evidence details](typed-query-readiness.md) ·
[Native review ledger](review-candidate-changes.md)

The [public Go API and module path](public-go-api.md) shipped in
[PR #478](https://github.com/edgepillar/zenon-spv/pull/478). The
`v0.1.0-rc1` Native v1/v2 Read-Only Inclusion Preview was published as a
[GitHub pre-release][rc1-release] on 16 December 2026 from the tag at
`238c339`. `v0.1.0-rc2` followed as a [second pre-release][rc2-release] on
18 December 2026 from the tag at `a834515`, and `v0.1.0-rc3` as a
[third one][rc3-release] on 24 December 2026 from the tag at `ba256da`. `v0.1.0-rc4` is the
[fourth][rc4-release], published on 26 December 2026 from the tag at `24de9aa`. Each release's
archives hold the CI-tested executables byte for byte, with `LICENSE`,
`THIRD_PARTY_NOTICES` and the CI manifest, and `SHA256SUMS` lists them. The rc1
files are not signed. The archives and tested candidates of rc2, rc3 and rc4 carry
Sigstore attestations from the manual [attestation workflow](release-attestations.md),
made after publication. The Go module resolves each tag to its commit. All four
followed the [release procedure](release-procedure.md):
[`tools/package-release.py`](candidate-artifacts.md#package-a-release)
rebuilt the rc1 assets byte for byte, and packaged rc2, rc3 and rc4 twice with identical
bytes. Vulnerability reports follow the [security policy](SECURITY.md). CI
builds macOS executables on the Intel image only. Hosted Apple Silicon runners
did not take a trial job within GitHub's capacity limits, last on 22 December 2026,
and the `darwin/amd64` executables run on Apple Silicon under Rosetta 2.

rc3 is the first release with files for Linux on arm64. CI runs the native
qualification there too. On 22 December 2026 all tests, and the commands of the
operator, consumer and observer guides with live nodes, passed on a hosted Linux arm64
runner at `b753d57`. This was our own run.

The preview source is [`238c339`][preview-source], the merge
of PR #543. Its [main CI][preview-ci] passed full Linux amd64, macOS amd64
and Windows amd64 qualification. All 40 run archives matched their GitHub
SHA-256 digests and ZIP CRCs. The candidate archive checker verified the
three tested candidates and their 21 executables against that revision and
the input fingerprint
`479ee5d9f22db24846ca93d0765237f6507134833fbaf038fca74e2f7f721bee`, which was
computed independently from a clean checkout. Linux and macOS report no
skips; Windows reports its five known skipped subtests. All 21 executables
record go1.27.5 and an unmodified `238c339` checkout. Only the Windows
`zenon-spv` links `golang.org/x/sys` v0.44.0, and the macOS executables
declare macOS 13.0. The public Go proxy resolved the commit as
`v0.0.0-20261210172354-238c339df4cc`. Its `h1:` hash matches the checksum
database, and all 929 module archive files match the Git source. A separate
offline macOS ARM64 Go consumer verified the recorded fixture inclusion,
reopened its checkpoint with the independently selected context pin and
refused a different pin. Since the separately qualified `afdac3b`, the
shipped code differs by the peer URL check from PR #534, x/sys v0.44.0 and
the Go 1.27.5 toolchain. Independent review of those changes and the
distribution review remain open.

An [11 December scoped review][rc1-scoped-review] of `238c339` covered the
`afdac3b` delta and an independent Linux amd64 run. The reviewer had reviewed
earlier pull requests and wrote none of this code. On Debian 13 with go1.27.5
from a clean checkout, the `internal/fetch` and `internal/verify` race tests
passed, and reverting `endpointKey` made the #534 duplicate-peer test fail.
The offline pilot passed 61 cases with no skipped subtests and reproduced the
input fingerprint above. The exported Linux candidate verified with its seven
executables. With those executables and a local mainnet node, a six-header
bundle was accepted and a five-header bundle was refused because the window
was not met. This is not a full source audit. Windows and macOS host
evidence, the full native v1/v2 review and distribution review remain open.
The [host evidence recipe](independent-host-evidence.md) lists the commands
and expected results for further independent hosts.

The rc2 source is [`a834515`][rc2-source], the merge of PR #577. Since rc1
it changes the code of the seven released programs in four places. PR #551
makes `internal/fetch` treat more spellings of one peer URL as the same
endpoint, such as a trailing root dot, an IPv4-mapped IPv6 address or a
zero-padded port, and six of the programs link that package. PR #569 makes
`derive-producer-schedule` refuse such spellings before it asks each peer for
its frontier; before, the run failed at the first range fetch. PR #575 makes
`zenon-spv watch` trim its `--rpc` selection as `fetch-bundle` already did.
PR #576 lets `fetch-bundle --genesis-config` bind header bundles to the
selected anchor, so a Go consumer can extend a resumed state with them.
PR #550 hardened `internal/bitcoin`, which no released program links. The
public Go API, `go.mod`, `LICENSE` and `THIRD_PARTY_NOTICES` are unchanged.
Its [main CI][rc2-ci] passed full Linux amd64, macOS amd64 and Windows amd64
qualification, and govulncheck reports no findings for linux/amd64,
darwin/amd64, darwin/arm64 or windows/amd64. All 40 run archives matched their
GitHub SHA-256 digests. The candidate archive checker verified the three tested
candidates against that revision and the input fingerprint
`443580f12fa675f629d4ccf555e39b43cc274e73568ae012096ed3d85b8d11fe`, computed
from a clean checkout; Windows again reports its five known skipped subtests.
All 21 released executables record go1.27.5 and an unmodified `a834515`
checkout. The Go proxy resolves `@v0.1.0-rc2` to that commit, its `h1:` hash
matches the checksum database, and all 947 module archive files match the Git
source. All 44 fuzz targets ran for five minutes each at `a834515` without a
failure.

An [18 December scoped review][rc2-scoped-review] covered the
`238c339..a834515` delta and an independent Linux amd64 run of `a834515`. It
is by the same reviewer as the rc1 review. They read the peer URL, schedule,
`watch`, `fetch-bundle` and Bitcoin changes and reported no correctness bugs.
Each of five targeted mutations made its new regression test fail. On
Debian 13 with go1.27.5, the offline pilot and the exported candidate check
passed with no skipped subtests and the input fingerprint above, and the two
public peers matched the embedded mainnet anchor. The published checksums
verified, and the Linux executables matched the tested candidate byte for
byte. It does not cover Windows or macOS or the full native v1/v2 source.

On 18 December the [`release-attest` run][rc2-attest] checked the six
published rc2 assets against `SHA256SUMS` and attested them in one Sigstore
attestation, at Rekor log index 4465707889. `gh attestation verify` accepted
each anonymously downloaded asset for that workflow on `main`, and it refused
a copy with one byte appended.

The rc3 source is [`ba256da`][rc3-source], the merge of PR #629. Its
[main CI][rc3-ci] passed full qualification on Linux amd64, Linux arm64, macOS amd64 and
Windows amd64, and govulncheck reports no findings for these four or for darwin/arm64.
The scan workflow left out linux/arm64 until 26 December 2026. A [later run][rc3-arm64-scan]
of the same source for that target had no findings either.
All 50 run archives matched their GitHub SHA-256 digests and ZIP CRCs. The candidate
archive checker verified the four tested candidates against that revision and the input
fingerprint `5ed01e95d14bcfa38042414e500a77291789c1128e08e108c188ea413e6f67c2`,
computed from a clean checkout; Windows again reports its five known skipped subtests.
All 28 released executables record go1.27.5 and an unmodified `ba256da` checkout, and a
rebuild on macOS gave the same bytes for each of them. The Go proxy resolves
`@v0.1.0-rc3` to that commit, its `h1:` hash matches the checksum database, and all
983 module archive files match the Git source. All 45 fuzz targets ran for six
minutes each at `ba256da` without a failure. `go.mod`, `LICENSE` and
`THIRD_PARTY_NOTICES` are unchanged.

On 24 December 2026 the [`release-attest` run][rc3-attest] checked the eight published rc3 assets
against `SHA256SUMS` and attested them in one Sigstore attestation, at Rekor log index
4578277465.

**Known problem in rc3 and earlier:** one hostile node can make every program that asks
nodes use several gigabytes of memory, or take seconds longer than its time limit. A
quorum does not prevent this. No false header or payment is accepted, and state files are
not damaged. `main` has the fix since 25 December 2026 ([#642][memory-fix]), and rc4
contains it.

The rc4 source is [`24de9aa`][rc4-source], the merge of PR #643. It adds 38 lines in five Go
files to the rc3 source, apart from tests, and no features. Besides the fix above,
`spv.ParseAddress` and `spv.ParseTokenStandard` refuse long texts without copying them, and
an empty `ProtocolProfileJSON` that is not nil is an error. An internal review and an outside
audit found these faults. The changes since `6ab6c2a` have no independent review yet. The
[main CI of rc4][rc4-ci] passed full qualification on Linux amd64, Linux arm64, macOS amd64 and
Windows amd64, and govulncheck reports no findings for these four and for darwin/arm64. All
50 run archives matched their GitHub SHA-256 digests and ZIP CRCs, and the candidate archive
checker verified the four tested candidates against that revision and the input fingerprint
`568127d72442a1e5769c90b1d1948c1f305f061dadf79d2d14b97f0c04d4683c`. All 28
released executables were rebuilt on macOS with the same bytes. The Go proxy resolves
`@v0.1.0-rc4` to that commit, and all 984 module archive files match the Git source. rc3 and
rc4 collected identical bundles from live nodes, and each continued a state file of the other
with the same result. With an address of 32 MB from a local node, `fetch-bundle` of rc3 used
860 MB of memory and that of rc4 133 MB. The [`release-attest` run][rc4-attest] attested the
eight published assets on 26 December 2026, at Rekor log index 4594129971.

Since rc2, the rc3 source adds `spv.ParseGenesisConfigJSON`, so a Go application can
read the CLI's `--genesis-config` anchor file under the CLI's rules without
importing internal packages. An accepted `VerifySegment` item now carries the
block's type, recipient, amount, token standard, consumed send hash and data
hash, so a payment check need not parse the bundle a second time.
`spv.VerifyAccountBlock` [checks one block](public-go-api.md#check-a-payment) that the
caller names, and refuses evidence for any other block. Four functions read and write
addresses and token standards as `z1…` and `zts1…` text, and the reason codes have
constants. `TimeAtHeight` gives the time of a retained momentum, `inspect-state` the
times of the oldest one and of the tip, and every event of `watch --json` the time of the
tip. So a program notices nodes that stand still.
`verify-segment --show-blocks` reports the recipient, token and amount of every accepted
block and the time of its momentum, so that programs in other languages need not read the
bundle.
With `--known-producers`, or `KnownProducersJSON` in the Go package, a block is accepted
only in a momentum that at least ten
[known producers](producer-set-verification.md#11-known-producers) support. This needs no
schedule for new momentums, and the nodes cannot make up such a block without the keys of
ten producers. The setting is off by default, and it has its own
[context schema](verification-context.md#fingerprint-encodings).
`fetch-bundle --genesis-config` now refuses a header window that starts below
the anchor height and a proof-only range that ends at or below it, because a
state from that anchor cannot use them. On Windows, a retained-only query or
`spv.LoadTrustedState` no longer makes a concurrent state save fail while it
has the file open. We [tested this][windows-save-run] on a hosted Windows Server
2025 runner with two `inspect-state` and two `--retained-only` loops on one state
file. With rc2, 789 of 900 saves failed and kept the previous state. With this
change, none of 900 failed.

A [22 December scoped review][post-rc2-scoped-review] covered `a834515..6ab6c2a`,
the first of these changes. It is by the same reviewer as the rc1 and rc2 reviews.
On Debian 13 with go1.27.5, build, vet and race tests were clean. They read the
changes in the six Go files outside the tests and reported no correctness issues.
Their one suggestion is in rc3 too: a Windows save that fails twice reports both
errors. The review does not cover Windows at run time or the changes after `6ab6c2a`.

Files from rc2 stay usable. On 23 December 2026, rc2 and `main` at `b4cfe54` gave the
same result in 563 of 567 comparisons of JSON reports, exit codes, context fingerprints
and state files, also when each version continued a state file of the other. In text
mode, 197 of 200 runs gave the same outcomes and reasons. All seven differences are one
change in the list below: a header for another chain is `REJECT` with a protocol profile
too. Bundles and checkpoints from live nodes were identical, and producer schedules had
the same `schedule_hash`. A state file of rc2 also works with `--known-producers`. On
24 December the programs of rc3 repeated a part of this: rc2 and rc3 collected identical
bundles from live nodes, and each continued a state file of the other with the same result.

On 23 December 2026 `watch` from `52f61ed` followed the two public nodes for three hours.
Each of its 1,034 ticks ended in a saved state, without a refusal or an error. After the
first minute it was six or seven momentums behind the nodes. It used at most 23 MB of
memory, 19 open files and two connections, and about as much at the end as at the
beginning. It was also [killed 1,000 times](watch-persistence.md#filesystem-boundary), and
no state was lost. These were our own runs on macOS.

Internal code reviews of `main` on 22 and 23 December 2026, a reading of the released
code that they did not cover, trials by AI agents in the role of new users, and trials
with full disks, wrong inputs and failing peers found defects that are also in rc2. This
work was done for the project and does not count as independent review. No finding showed
an inclusion accepted without its evidence. In rc3:

- An empty path for `--schedule`, `--state`, `--genesis-config` or `--protocol-profile`
  is a usage error. A script with an unset variable, such as `--schedule "$SCHEDULE"`,
  ran without the producer check and could end in `ACCEPT`, and an empty `--state` saved
  nothing. An empty `ProducerScheduleJSON` that is not nil had the same effect in the Go
  package. A pinned fingerprint already noticed the missing schedule.
- An empty entry in `--peers` or `ZENON_SPV_PEERS` is an error in every program. With
  `--peers "$NODE1,$NODE2"` and an unset second variable, the first node decided alone.
  `fetch-bundle` also refuses an empty entry in `--commitments` and `--segments`. It left
  this evidence out, and the verifier accepted the rest.
- A header for another chain is `REJECT / ReasonChainIDMismatch` with a
  protocol profile too. It was `REFUSED / ReasonProtocolProfileMismatch`.
- A header without a time, or with one that is not later than the time of the header
  before it, is `REJECT / ReasonTimestampNotIncreasing`. Every node refuses such a
  momentum, but the verifier accepted it.
- A mainnet anchor at an embedded checkpoint height must match that checkpoint.
- The [commands for the switch to version 2
  momentums](header-versions.md#continue-after-a-network-starts-v2) start the new state at
  the oldest momentum of the old one. They used its tip, so a payment of the last minutes
  before the switch could no longer be checked. They also failed for a state with
  `--retain-headers`.
- When the network has replaced its last momentums, a state with the old ones no longer
  changes. A guide now says [how to go on](anchor-configuration.md#start-again-from-an-older-momentum).
- Encoding `spv.VerifiedState` as JSON fails instead of writing `{}`.
- On Linux and macOS a state path through `symlink/..` locks the directory that
  the state file is in. Two writers could hold different locks for one file.
  A path starting with `..` had the same problem in a working directory entered
  through a link. There `fetch-bundle` and `derive-producer-schedule` could
  write their output to the wrong parent. `observe-block` could select another
  input file or private directory for either kind of path.
- A peer that adds a resource price to a v1 momentum causes a peer disagreement
  instead of a rejection of the agreed headers.
- A second SIGINT or SIGTERM ends a `watch` whose output reader stopped reading.
- The exported programs are built without C. The Linux programs of rc2 need glibc
  2.34 and do not start on Alpine, Rocky Linux 8, Debian 11 or Ubuntu 20.04.
  Without C they are static and ran on all of these. Any host can now
  [rebuild and compare](candidate-artifacts.md#rebuild-the-programs) every program.
  For rc2 this works for the macOS and Windows programs. Its Linux programs matched
  only on Ubuntu 26.04 with the compiler of CI.
- RPC clients use HTTP/1.1 only. With a peer that offers HTTP/2, a connection that
  stopped answering, for example after a laptop slept, could block every later
  query of a running `watch` to that peer.
- `fetch-bundle` reuses its peer connections for `--segments`, and RPC clients
  use the proxy environment variables. A query that finds its reused connection
  closed by the peer is sent again on a new one. It was reported as a failure.
- `fetch-bundle --timeout` also applies to a single slow request. Every request
  ended after 30 seconds before, and still does in the `experimental-*` subcommands.
- `fetch-bundle --quorum` also tolerates a silent or very slow peer. With the default
  `--timeout` such a peer used up the time of the others, and the command failed. In
  `watch` all peers beyond the quorum together delay a tick by less than 30 seconds,
  usually by about 12 for a silent peer. It was 90 for each tick.
- `watch` ends a connection to an HTTPS peer that never completes the TLS handshake.
  Every tick left another one open.
- Bytes that a peer sends after a complete answer no longer appear on stderr. Go's HTTP
  client quoted them there.
- `derive-producer-schedule` records only the scheme and host of each peer in the
  schedule file. It recorded the full URL, as documented, with any password or
  key in it.
- `observe-block` refuses `--height` and `--count` values with a leading zero. The
  collector read them as octal and fetched another range than the one checked.
- The `verify-*` commands exit 70 if their text report cannot be written completely,
  for example because the disk is full. They could exit 0 after losing the last
  lines, such as the caveats. `--json` already behaved this way.
- A failed connection, state lock or schedule output says why, for example
  `connection refused`, `host name lookup failed`, `its directory does not exist` or
  `no space left on device`. The texts still contain no URL or path. If `--timeout`
  ends a run of `derive-producer-schedule`, the error names that option. The text errors
  of `inspect-state` and `inspect-config` name the usual causes, and `observe-block`
  names the wrong option.
- `fetch-bundle` says in a `NOTE` how many of the requested blocks its momentums do not
  confirm. It printed only `OK` lines for a bundle that the verifier then refused.
- Headers that do not follow the state are refused with both heights. The message called
  the tip of the state an anchor. An unusable anchor or `--retain-headers` value is no
  longer reported as an invalid retained state.

None of these changes is in rc2.

The earlier proposed source [`0393229`][earlier-preview-source] passed full
Linux amd64, macOS amd64 and Windows amd64 CI. Qualification checked 40 CI
archives and 21 binaries against that source. The public Go proxy resolved
the commit as `v0.0.0-20261202085814-03932299701e`, and a separate offline
macOS ARM64 Go consumer verified fixture inclusion and reopened its
checkpoint using an independently selected context pin.
[Full CI][earlier-preview-ci]

A later source rehearsal used the public Go pseudo-version
[`v0.0.0-20261203070229-93239fc5df01`][current-preview-module].
The checksum database validated the module and all 910 archive entries
matched the exact Git source. The public archive example on macOS ARM64
verified 74,630 recorded mainnet v1 headers and saved the historical H74631
checkpoint. A separate Go consumer reopened it and verified the selected
H74650 account inclusion. The five-successor and wrong-context controls
refused. [Historical selection](native-archived-cli-replay.md#replay-from-the-source-selected-mainnet-genesis)

For the recorded v2 testnet case, the public Go API and the CI macOS amd64
CLI separately advanced the H12 checkpoint by 6,132 headers. Both
serialized the same H6144 checkpoint as the archived reference. Each
reopened the other's output and matched all five preselected account blocks.
The Go API refused the original proof envelope's predecessor label. A
separate copy bound that envelope to the configured genesis and retained the
original proof values. The CLI consumer refused the wrong fifth target.
The replays were offline and retain the recorded producer schedule's
observational provenance. [Historical testnet selection](native-archived-cli-replay.md#candidate-and-input-selection)
[Exact-source CI][current-preview-ci]

The `0393229` and `93239fc` runs built their executables with go1.25.14,
the last Go 1.25 release, and `golang.org/x/sys` v0.43.0. Go 1.25 no longer
receives security fixes. v0.43.0 contains GO-2026-5024 in a Windows function
that neither source calls directly. The released source `238c339`
builds with Go 1.27.5 and `golang.org/x/sys` v0.44.0, and
[govulncheck](go-vulnerability-scan.md) reports no findings for it.

The follow-up runtime `b2c4cc7` passed full Linux,
macOS and Windows CI with 40 verified archives and 21 binaries. An offline
Linux amd64 guest ran the exact `zenon-spv`, `observe-block` and
`consume-query-report` binaries from CI artifact `15605006056`. It matched
the original five preselected v2 testnet targets. The wrong-target control
returned `target_mismatch`. The selected inputs still matched their original
digests. The outer reader on the macOS host checked the actual observer
exits of 0 and 2. The guest used one virtual CPU and 512 MiB of allocated
memory. The 5.37-second run included boot and both cases.
[Source][linux-replay-source] · [Exact-source CI][linux-replay-ci] ·
[Historical fixture scope](native-archived-cli-replay.md)

The Linux amd64 preview binaries from `93239fc` exited with SIGILL on
an emulated Nehalem CPU without AVX. The pinned Ubuntu compiler's
`x86-64-v3` default affected cgo even though the Go build used
`GOAMD64=v1`. Exported Linux amd64 candidates now request the baseline
from both compilers. The archived binaries retain their original digests.

The Linux amd64 candidate at `6214550` links six of its seven binaries
to `libc.so.6` through `/lib64/ld-linux-x86-64.so.2`. Their highest required
glibc symbol version is `GLIBC_2.34`. The `consume-query-report` binary is
statically linked. In an offline Nehalem guest with Rocky Linux glibc 2.34,
`zenon-spv` and `fetch-bundle` reported the selected revision. The retained
v2 segment matched all five selected targets and the wrong-target control
returned `target_mismatch`. A second offline run used the exact Linux
binaries from `6bf3f84` on the same CPU and libc. It matched the five targets
and returned the same refusal for the wrong target. Candidates after
`v0.1.0-rc2` contain no C code and need no libc.
[Baseline CI][linux-baseline-ci] · [Follow-up CI][linux-floor-replay-ci]

The seven Intel macOS binaries from the same source declare macOS 12.0 in
their Mach-O load commands. The Windows binaries are AMD64 PE32+ console
executables. Go 1.25 requires Windows 10 or Windows Server 2016 as the minimum.
CI now builds with Go 1.27, so later macOS binaries require macOS 13 Ventura;
the Windows minimum is unchanged. Independent Windows execution remains open.
[Go platform requirements][go-platform-requirements]

The [3 December maintainer response][zeno-phase-2] describes a future
`smt-v2` format shared by the node and executor, with a different proof
encoding and verification procedure. The [current devnet source list][zeno-sources]
still selects the recorded-format node. Existing proof results apply to their
pinned format and profile. The maintainer's chain-69 profile starts v3 at H3
after v1 at H1–H2 and uses the three genesis pillars.

The experimental BatchEntry collector checks the peer's selected height, chain
and hash before height-keyed proof reads. A resumed query whose proof height
is already in the checkpoint uses one separate identity lookup and emits
only successor headers. The owned verifier still selects the trusted
checkpoint, context and StateRoot. A pruned or pre-activation reply fails the
collection.

An offline ARM64 guest replayed the same archived chain-69 H2 and H3 inputs
with the same test binary built from [SPV `4ecd889`][archived-opening-source]
and the [archived node revision][archived-prebuild-node]. Around 180 seconds
after the replay released the H2 callback, the half-core run had written
75,311 period points and the full-core run had written 146,909. The full-core
run read H3 from the local ledger after 275.33 seconds. Its hash and StateRoot
matched the capture.
An independent check reconstructed the 208-byte H3 hash input and verified
the recorded signature. This measurement covers the archived opening in that
guest. Hosted readiness and the positive vault read remain open.

The core-only PR run for the pinned Go example completed in 6 minutes
24 seconds with 64 reported steps on Linux, macOS and Windows.
[Core-only PR CI][preview-pr-ci]

The earlier source [`6f9c259`][runtime-source] passed with 44 verified archives
across its general and preparation workflows. [General CI][runtime-ci] ·
[Preparation CI][preparation-ci]
The earlier [first-insertion CI][insertion-ci] retains its Linux half-core
measurement at `f5543e8`.

| Delivery and gate | Status | Scoped state |
| --- | --- | --- |
| D0 / G0 | **CLOSED (Scoped)** | One chain-69, domain 1, batch 0 attempt was selected and bound to its runner, contract and component sources. Its one-run authorization was consumed. |
| D1–D2 / G1 | **CLOSED (Scoped)** | The experiment checked the configured H2 anchor and v3 range H3–H127 under finite closed-ledger producer slots. Intended-network agreement remains open. |
| D3 and native D5 / G2 | **CLOSED (Scoped)** | The selected owned read succeeded at H126. Three present rows matched one header root and all 17 stored gateway fields matched. The archived macOS candidate reproduced the result offline. |
| D4 | **OPEN** | The `e5cefd7` attempt stopped at RPC startup before vault setup and deposit. The first positive vault read requires a deposit-linked numeric batch with a nonzero L2 root and a matching retained gateway proof. [Read-only storage consumer](owned-l2-storage-read.md) |
| N2 / G3 | **OPEN** | The archived node switched branches, recovered from process interruptions, refused mismatched stored components and rebuilt them from the selected ledger. First-insertion measurements are recorded. A supported node/profile decision and wider lifecycle qualification remain open. [Recovery evidence](#retained-snapshot-recovery) · [Node recovery review](node-recovery-review.md) |
| N1 and S1 / G4 | **OPEN** | The selected reconstructed H4 image passed offline native prebuild, chain initialization, sequential rollback and archived branch restoration. Original node snapshot import and an authorized representative R1 capture remain open. [Recovery evidence](#retained-snapshot-recovery) · [Data intake](https://github.com/edgepillar/zenon-spv/issues/270) |
| G5 | **OPEN** | Intended-network trust inputs and a scoped consumer pilot remain open. An author-run mainnet pilot of the public API from outside the module (PR #580) is not an independent consumer. |
| D6 / G6 | **OPEN** | Scoped reviews of [rc1][rc1-scoped-review] and of the [`238c339..a834515` delta][rc2-scoped-review] are recorded, each with an independent Linux amd64 run. A [third one][post-rc2-scoped-review] covers `a834515..6ab6c2a`. The rest of the rc3 delta, `6ab6c2a..ba256da`, and the rc4 delta, `ba256da..24de9aa`, have no independent review yet. The assets of [rc2][rc2-attest], [rc3][rc3-attest] and [rc4][rc4-attest] carry Sigstore attestations; the rc1 assets do not. Full independent review and independent Windows and macOS host evidence remain open. |
| G7 | **OPEN** | Applicable hash/profile decisions require their own evidence. |

| Active track | Next action |
| --- | --- |
| Zeno read-only | Hosted trace work stays paused while the published native previews await external review. The positive vault proof remains open. [Startup evidence](node-recovery-review.md#first-insertion-catch-up-and-readiness) |
| Native v1/v2 | The native CLI replay matched five preselected v2 testnet targets. A separate retained-only workflow matched one historical mainnet v1 account block under its selected checkpoint. Choose the next target, trust inputs and named consumer independently. [v2 replay](native-archived-cli-replay.md) · [v1 replay](native-archived-cli-replay.md#historical-mainnet-v1-account-block-inclusion) · [Native pilot scope](native-roadmap.md#start-the-real-consumer-pilot) |

## Retained snapshot recovery

The [R1 recovery handoff](state-root-r1-intake.md) describes disjoint range
repair, recount from retained fragments, and comparison with a selected header.
A separate offline rehearsal rebuilt two fresh LevelDB images from retained
chain-69 raw ledger streams. The
[packaged exporter at `87f86e6`][round-trip-export-ci] reopened the closed
images and reproduced all 99 H3 records and 101 H4 records byte for byte.
The reconstruction refused a truncated H3 stream and refused H4 data selected
as H3 even though both fixtures had the same projected root.

In a separate interruption control, the reconstruction exited after syncing
its first 32 H3 records. The destination was still absent. A fresh attempt at
the same destination reproduced all 99 records and a subsequent attempt
refused to overwrite the completed image. This interruption control exercised
the raw-ledger exporter.

A subsequent rehearsal reconstructed four forward and inverse patch pairs
from the archived chain-69 opening. The H1 write set matched the configured
genesis changes hash. The archived H2–H4 headers passed hash and signature
checks. An independent read-only LevelDB export reproduced the 101 H4 records
and refused a mismatched frontier and a damaged journal.

The [pinned node revision][archived-prebuild-node] reopened the reconstructed
H4 image and checked all four physical patch pairs and historical views.
In three separate processes, offline state-tree prebuild, `Chain.Init` from
the prebuilt tree, and `Chain.Init` from an empty tree reached the same H4
momentum identifier. All four rebuilt roots matched the independently
projected roots, including the commitments in the archived H3 and H4 headers.
Both `Chain.Init` runs reported the state tree ready, and each process closed
its managers. The frozen ledger files retained their byte digests.

A separate rehearsal ran the [node's rollback and restoration call order][archived-rollback-order]
against a disposable reconstruction of the same H4 ledger. It rolled back
from H4 to H3 and H2, reopened H2, restored H3 and H4 using the archived signed
momentums, and reopened H4. Each of the seven phases used a fresh process and
closed the managers. The ledger, cache and state tree agreed on the full
momentum identifier at every height. The cache and tree also matched the
expected frontiers on disk before initialization could reconcile them.

At H2, the removed momentum entries, patch pairs and root versions were
absent. After restoration, the H4 image again matched the 101 effective
records, all four patch pairs and all four selected roots. The source seed
retained its byte digest.

The [native chain bridge][archived-insertchain] was also tested offline with
the [two recorded signed openings](typed-query-evidence-2026-11-27.md#original-node-replay-of-the-recorded-openings).
From the primary H2, `InsertChain` refused the alternate H2 alone under its
length rule. The primary ledger, cache and state tree matched their expected
state after the refusal. Given the linked alternate H2 and H3, `InsertChain`
accepted the longer branch. A fresh process reopened at the alternate H3
with 99 effective ledger records, three patch pairs and matching roots
and frontiers. The primary H2, H3 and H4 hashes were absent from the ledger.
The native bridge checked the archived signatures and the selected
producer slots during the switch.

Two process interruption controls used the same node revision and recorded
branches. Each stopped during the native bridge's rollback to the common H1
without closing the managers. Read-only inspection before `Chain.Init`
verified the full height and hash of each on-disk frontier.

| Exit boundary | Ledger | Cache | State tree |
| --- | --- | --- | --- |
| After ledger rollback | H1 | Primary H2 | Primary H2 |
| After cache rollback | H1 | H1 | Primary H2 |

In both controls, a fresh `Chain.Init` reconciled all three stores at H1.
The native bridge then replayed the two archived alternate momentums.
Another process reopened at the exact alternate H3 and reproduced 99
effective ledger records and three patch pairs. The locally derived
`BatchEntry` key for domain 1, batch 0 yielded the same 259-byte absence
proof after replay and reopening. An independent reader matched the proof
bytes to the archived witness and reconstructed the root in the alternate
H3 header. Both interruption controls ran offline on macOS arm64.

Two further process interruption controls bracketed the alternate H3 ledger
write. The node advances the cache and state tree before writing the ledger.
Before that write, the persisted ledger was at alternate H2 and the derived
stores were at alternate H3. A fresh `Chain.Init` returned them to the full
H2 identifier. The native bridge then applied archived H3. After the ledger
write, all three stores reopened at the full H3 identifier. Both routes
reproduced the archived absence proof.

A separate check paired the verified alternate H3 ledger with the primary H3
cache, then with the primary H3 state tree. The headers shared a StateRoot
and height but had distinct momentum hashes. `Chain.Init` refused both pairs
and left the state tree unready. These checks used independent APFS clones.
Rebuilding both stores in fresh directories from a copy of the selected
ledger restored its exact H3 identifier and archived absence proof.
A subsequent reopen confirmed the result. The original component copies
retained their byte digests.

Live-network fork choice, original node snapshot import, power-loss
durability and representative-data measurement remain open.

Use [`churn.py rollback`](../tools/ledger-inventory/README.md#verify-a-selected-rollback-patch)
with a lower snapshot manifest and candidate projection to prepare a rollback
report. For the [experimental header comparison](typed-state-roadmap.md#experimental-snapshot-root-comparison),
supply the lower height and hash, the report and its digest, and
`--expect-rollback-from-hash <upper-hash>`. Independently select both hashes.
The verifier checks the lower root and the exact direct successor in the
accepted header window. The lower header must still satisfy configured depth.
The report records the comparison under `rollback`. Patch provenance, original
snapshot completeness and state-value acceptance require separate evidence.

## Retained reference-gas renewal attempts

| Run and source | Terminal outcome and record |
| --- | --- |
| [44961621978](https://github.com/edgepillar/zenon-spv/actions/runs/44961621978/attempts/1), `740518e` | `UNKNOWN` at fixture deposit. [Opening replay](typed-query-evidence-2026-11-27.md#opening-and-terminal-outcomes) |
| [45905746425](https://github.com/edgepillar/zenon-spv/actions/runs/45905746425/attempts/1), `f058474` | `UNKNOWN` at fixture configuration. [Opening replay](typed-query-evidence-2026-11-27.md#opening-and-terminal-outcomes) |
| [46148797542](https://github.com/edgepillar/zenon-spv/actions/runs/46148797542/attempts/1), `c64f545` | `DEVNET_CONSUMER_ACCEPTED` for the selected owned read. [Accepted query](typed-query-evidence-2026-11-27.md#successful-owned-batchentry-query-on-28-november) |
| [46471168172](https://github.com/edgepillar/zenon-spv/actions/runs/46471168172/attempts/1), `55d850c` | `UNKNOWN` at `fixture-deposit` after the deployment receipt check reported `deployment_receipt_identity`. |
| [46518035321](https://github.com/edgepillar/zenon-spv/actions/runs/46518035321/attempts/1), `c405dc7` | `REFUSED` at `owned_rpc_readiness_deadline`. The RPC frontier was H2 and the pillar frontier was H6 in the post-deadline observations. The owned runtime was observed closed. [Startup evidence](node-recovery-review.md#first-insertion-catch-up-and-readiness) |
| [46538285329](https://github.com/edgepillar/zenon-spv/actions/runs/46538285329/attempts/1), `f5543e8` | `REFUSED` at `owned_rpc_readiness_deadline` before vault setup and deposit. The RPC frontier remained H2 and the sampled pillar was at H6. The post-stop RPC inspection reported exit code 137. [Startup and shutdown evidence](node-recovery-review.md#first-insertion-catch-up-and-readiness) |
| [46761211601](https://github.com/edgepillar/zenon-spv/actions/runs/46761211601/attempts/1), `e5cefd7` | `REFUSED` at `owned_rpc_readiness_deadline`. The last recorded RPC candidate was H2. The transaction fixture commands did not start and the run did not verify a positive vault balance. |

Earlier source cohorts and attempts retain their
[15 November evidence records](typed-query-evidence-2026-11-15.md)
and [readiness history](typed-query-readiness.md).

[runtime-source]: https://github.com/edgepillar/zenon-spv/commit/6f9c2595492b08b9669c9c658c3c18338899d7b5
[runtime-ci]: https://github.com/edgepillar/zenon-spv/actions/runs/46774779361/attempts/1
[rc1-release]: https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc1
[rc2-release]: https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc2
[rc4-release]: https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc4
[rc4-source]: https://github.com/edgepillar/zenon-spv/commit/24de9aadd2d28a92dfd1fae2fc7b823dbbe06cf9
[rc4-ci]: https://github.com/edgepillar/zenon-spv/actions/runs/51935079052/attempts/1
[rc4-attest]: https://github.com/edgepillar/zenon-spv/actions/runs/51962309267/attempts/1
[rc3-arm64-scan]: https://github.com/edgepillar/zenon-spv/actions/runs/51925534659
[memory-fix]: https://github.com/edgepillar/zenon-spv/pull/642
[rc3-release]: https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc3
[rc3-source]: https://github.com/edgepillar/zenon-spv/commit/ba256dac58fb040d7dc4e34ddfb6721ea0cafa2b
[rc3-ci]: https://github.com/edgepillar/zenon-spv/actions/runs/51461533980/attempts/1
[rc3-attest]: https://github.com/edgepillar/zenon-spv/actions/runs/51618565117/attempts/1
[rc2-source]: https://github.com/edgepillar/zenon-spv/commit/a834515cc011455415b0b4018c30da15d0bf3eba
[rc2-ci]: https://github.com/edgepillar/zenon-spv/actions/runs/50202213763/attempts/1
[windows-save-run]: https://github.com/edgepillar/zenon-spv/actions/runs/50982980741
[rc2-attest]: https://github.com/edgepillar/zenon-spv/actions/runs/50304855992/attempts/1
[preview-source]: https://github.com/edgepillar/zenon-spv/commit/238c339df4ccbe3e5724210c83a64f08c7727c93
[preview-ci]: https://github.com/edgepillar/zenon-spv/actions/runs/48603645671/attempts/1
[rc1-scoped-review]: https://github.com/edgepillar/zenon-spv/issues/527#issuecomment-7613254653
[rc2-scoped-review]: https://github.com/edgepillar/zenon-spv/issues/527#issuecomment-7846119910
[post-rc2-scoped-review]: https://github.com/edgepillar/zenon-spv/issues/527#issuecomment-7958603133
[earlier-preview-source]: https://github.com/edgepillar/zenon-spv/commit/03932299701eeee373bbedcc319819ce2779e6fb
[earlier-preview-ci]: https://github.com/edgepillar/zenon-spv/actions/runs/46846328349/attempts/1
[preview-pr-ci]: https://github.com/edgepillar/zenon-spv/actions/runs/46845191185/attempts/1
[linux-replay-source]: https://github.com/edgepillar/zenon-spv/commit/b2c4cc7db29e72008dbb1d6216fb39c77c11589a
[linux-replay-ci]: https://github.com/edgepillar/zenon-spv/actions/runs/46880436126/attempts/1
[round-trip-export-ci]: https://github.com/edgepillar/zenon-spv/actions/runs/47008767369/attempts/1
[archived-prebuild-node]: https://github.com/digitalSloth/go-zenon/commit/2835c436b197fece5c76adf4ba8dc1decca2e3ea
[archived-rollback-order]: https://github.com/digitalSloth/go-zenon/blob/2835c436b197fece5c76adf4ba8dc1decca2e3ea/protocol/chain_bridge.go#L26
[archived-insertchain]: https://github.com/digitalSloth/go-zenon/blob/2835c436b197fece5c76adf4ba8dc1decca2e3ea/protocol/chain_bridge.go#L151
[archived-opening-source]: https://github.com/edgepillar/zenon-spv/commit/4ecd8894807fc430f7da020c4996bec9efe6ddea
[insertion-ci]: https://github.com/edgepillar/zenon-spv/actions/runs/46534694592/attempts/1
[preparation-ci]: https://github.com/edgepillar/zenon-spv/actions/runs/46774779436/attempts/1
[current-preview-module]: https://sum.golang.org/lookup/github.com/edgepillar/zenon-spv@v0.0.0-20261203070229-93239fc5df01
[current-preview-ci]: https://github.com/edgepillar/zenon-spv/actions/runs/47054713825/attempts/1
[zeno-phase-2]: https://github.com/Zeno-L2/zeno-devnet/issues/1#issuecomment-7375610921
[zeno-sources]: https://github.com/Zeno-L2/zeno-devnet/blob/cf1c9c0e0f0ca3b257bdbd019c5589c2c27f748f/sources.txt

[linux-baseline-ci]: https://github.com/edgepillar/zenon-spv/actions/runs/47095560148/attempts/1
[go-platform-requirements]: https://go.dev/wiki/MinimumRequirements
[linux-floor-replay-ci]: https://github.com/edgepillar/zenon-spv/actions/runs/47105581063/attempts/1
