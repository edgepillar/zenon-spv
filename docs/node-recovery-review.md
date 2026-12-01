# Node startup and retained-root recovery review

This packet supports N2 and G3. The selected chain-69 experiment established
one [owned BatchEntry read][query]. An adopted node revision and a supported
network profile each need their own review and qualification.

## Startup command costs on the owned fixture

The [original run and archive][archive] bind attempt 1 of run
`46148797542` to runner `c64f5453521f4f334bcb6205bbe00d9adfed3980`
and the reference-gas node `2835c436b197fece5c76adf4ba8dc1decca2e3ea`.
The 623,651-byte archive has SHA-256
`e891ffcef7d37f18a41d7028880b0cb08ffbad9c695121b8d7c2b1a7d87014ba`.
The timings come from its indexed start, launch and completion receipts.
Each listed command exited zero and recorded complete capture. Durations
are rounded to three decimal places.

| Recorded command | Elapsed seconds |
| --- | ---: |
| Start first pillar container | 0.120 |
| Start second pillar container | 0.106 |
| Start third pillar container | 0.107 |
| Start RPC node container | 0.104 |
| Build node image | 58.297 |
| Build executor image | 28.216 |
| Install npm dependencies | 40.892 |
| Configure the fixture | 556.533 |
| Complete the test deposit command | 589.791 |

The four node start commands total **0.436 seconds**, using the unrounded
receipts. The two image builds and npm install total **127.406 seconds**.
Configuration and deposit total **1,146.323 seconds**. These sums cover
the named commands. Node readiness and `Chain.Init` need separate timing
markers on the selected node. The existing [resource report][query] records
a sampled peak of 3.18 GiB of new disk use for the whole fixture. Retain
these phase boundaries when deciding where to measure or optimize next.

## First-insertion catch-up and readiness

At the pinned reference-gas node, the synchronous [point listener][points]
fills completed periods and epochs before returning from the insertion
callback. The 15 November window in the isolated unsigned H2 fixture produced
182,718 period points, 365,945 database Gets and 183,353 Puts. In the initial
unconstrained observations the listener took 38.8–52.2 seconds across three
hosts. [Measurement and fixture scope][catchup]

Two paired Linux trials used the same binary within each pair, fresh databases
and one Go worker. With a 0.5 CPU quota the listener took 90.9 and 96.4 seconds
for the same workload, compared with 44.3 and 46.6 seconds without the quota.
Both capped samples exceeded the recorded 90-second readiness deadline. The
cause of the signed fixture's readiness timeout remains open. Time the
listener and the first successful full-identifier read separately on the
selected node. [First pair][cpu-first] · [Second pair][cpu-second]

The later D4 attempt at `c405dc7` stopped during the 180-second startup wait.
The first transport call returned no response bytes. The following readiness
reads recorded H1 16 times and then H2 13 times. After the deadline, sync
reported current height 2 and target height 3. Sequential frontier reads
observed the pillar at H6 and the RPC node at H2. The runner observed its
runtime closed before reaching vault setup. [D4 attempt][d4-startup]

Both runs used the same startup wait implementation. An offline replay of
their retained responses reached H3 on the final probe of the earlier
successful query. The D4 attempt first observed H2 two probes later than
that earlier run. On the configured cadence, this leaves about 75 seconds
after the first H2 observation. The replay uses a simulated clock and the
recorded response order. The cause of the live follower stall remains open.
Measure H2 visibility, completion of the insertion listener and the first
full-identifier H3 read separately on the pinned RPC node.
[Earlier query][query] · [D4 attempt][d4-startup]

The first-insertion run on the merged `f5543e8` tree measured the same
fixed-window workload on one Linux test binary. The listener took 32.37 s
without a CPU quota and 67.84 s with `cpu.max=50000 100000`. During the
half-core case the RPC exposed the exact H2 identifier 0.30 ms after
insertion began. [Main first-insertion evidence][d4-timing]

The signed attempt on that source first read H2 at probe 21. Its final
readiness probe, number 30, still returned the same H2 identifier. The
archived command entries have modification times 56 s apart at the ZIP
format's two-second resolution. The post-deadline probes again observed a
pillar at H6 while the RPC stayed at H2. The deadline expired before
configuration and deposit. [Second D4 attempt][d4-startup-repeat]

At cleanup the Docker stop command for the RPC returned zero after 30.18 s.
The subsequent inspection reported `exited`, PID zero and exit code 137.
The runner left graceful RPC closure unqualified, and the other three
nodes met their closure checks. The cause of the live insertion stall
and the RPC shutdown delay remains unestablished. The offline reader
binds the stop-state summary to the retained stop and inspection command
receipts and the owned RPC cleanup entry. [Retained archive][d4-stop-archive]

## Full height and hash across recovery

The [original-node replay][replay] used the same reference-gas node revision,
tree `f89d645c7f5be85dfe10dc7a510d80df7965d22f`, in five fresh processes.
It rolled back from v3 H4 to the exact v1 H2, rejected a foreign H2 at the
same height, rewound to genesis and applied and reopened a replacement
v3 H3. The two H3 headers had different hashes and equal StateRoots. The
initial probe found a height-indexed StateTree read that returned root
and proof data for a foreign hash. The completed replay guarded every
read with the full ledger identifier.

The separate [hash-bound storage replay][patched] used the two-file patch
at derived runtime tree `79140277a54a167be84d79366eb51b0f0fc7a95a`
before adding the harness. It repeated all five lifecycle phases on a fresh
ledger and matched nine independently checked proof results. Direct
`StateRoot` and `GetProof` calls refused five foreign or missing-hash
selections with `ErrVersionIdentityMismatch`. Its build took 37.31 seconds
and the five processes took 3.25 seconds in total. The largest sampled
build workspace held 441,970,081 logical bytes. The patch changes the
StateTree disk format. The replay covers fresh research stores.

## Decisions for the node and protocol reviewers

1. Which node revision and disk format should be qualified? Define how to
   recognize the previous format, how to rebuild or migrate with full
   identifiers, and how to recover or roll back after an interrupted change.
2. Which root and proof API should serve the full height and hash tuple?
   Specify the result for retained data, pruning, foreign hashes and
   unavailable data during startup, reorg and snapshot import.
3. Which network profile and predecessor evidence authorize the first v3
   header and its finite producer schedule? Record the profile and format
   decision alongside the [mixed-version design][profile].
4. What readiness event should operators time? Measure start, ready-to-serve
   and first successful full-identifier read on the selected node. Select
   limits for fresh start, restart, and snapshot join before qualifying
   representative datasets.

The [devnet coordination thread][coordination] records the original profile
questions. G3 closes with a reviewed revision and profile plus observed
startup, recovery, root and proof reads, pruning, reorg and import behavior
under that selection. G4 uses the separate [representative-data intake][r1].

[archive]: https://github.com/edgepillar/zenon-spv/actions/runs/46148797542/artifacts/15265652595
[query]: typed-query-evidence-2026-11-27.md#successful-owned-batchentry-query-on-28-november
[points]: https://github.com/digitalSloth/go-zenon/blob/2835c436b197fece5c76adf4ba8dc1decca2e3ea/consensus/points.go#L71
[catchup]: first-insertion-catchup.md
[cpu-first]: https://github.com/edgepillar/zenon-spv/actions/runs/44947831301/attempts/1
[cpu-second]: https://github.com/edgepillar/zenon-spv/actions/runs/44944760245/attempts/1
[d4-startup]: https://github.com/edgepillar/zenon-spv/actions/runs/46518035321/attempts/1
[d4-timing]: https://github.com/edgepillar/zenon-spv/actions/runs/46534694592/attempts/1
[d4-startup-repeat]: https://github.com/edgepillar/zenon-spv/actions/runs/46538285329/attempts/1
[d4-stop-archive]: https://github.com/edgepillar/zenon-spv/actions/runs/46538285329/artifacts/15433959983
[replay]: typed-query-evidence-2026-11-27.md#cross-the-v3-activation-boundary-and-reopen-a-replacement-branch
[patched]: typed-query-evidence-2026-11-27.md#replay-with-experimentally-hash-bound-node-storage
[profile]: mixed-version-profile-adr.md
[coordination]: https://github.com/Zeno-L2/zeno-devnet/issues/1
[r1]: state-root-r1-intake.md
