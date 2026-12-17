# Fuzzing

The root module has Go fuzz targets for its parsers, decoders and URL
handling, and for the public `spv` API, whose bundle methods take raw
consumer bytes. The ordinary test suite runs each target's seed inputs as unit
tests. Generating new inputs happens only in the
[`fuzz`](../.github/workflows/fuzz.yml) workflow or when you run a target
yourself.

## Weekly workflow

The `fuzz` workflow runs every Tuesday at 04:41 UTC and can be started by
hand with 10, 60 or 120 seconds per target; the schedule uses 60 seconds. A
pull request that changes only the workflow runs a 5-second smoke pass.

A discovery job runs [`tools/fuzz-all.py`](../tools/fuzz-all.py), which reads
`go test -list '^Fuzz' ./...`, so a new target is fuzzed without editing a
list. Each package with targets gets its own Linux job, which runs the
package's targets one after another with the same tool and continues after a
failure. The workflow uses no macOS or Windows runner, so it does not
add to the [macOS queue](ci-change-scope.md#macos-capacity).

When a target fails, Go writes the failing input below the package's
`testdata/fuzz/<target>/` directory. The job uploads those files as the
`fuzz-failing-inputs-<package>` artifact and keeps it for 30 days.

## Reproduce a failure

Download the artifact and copy its files into the same paths in a checkout.
Then run the single input as an ordinary test, for example:

```sh
go test -run 'FuzzEndpointKeyIsStable/<input-id>' ./internal/fetch
```

After the fix, commit the input under `testdata/fuzz/` so that every later
test run checks it.

## Run targets locally

`make fuzz` runs every target for 10 seconds, one after another, and reports
each failing target at the end. Set the time per target or select packages:

```sh
make fuzz FUZZTIME=60s
python3 tools/fuzz-all.py --list
python3 tools/fuzz-all.py --package ./internal/fetch --fuzztime 2m
```

`--fuzztime` also accepts an iteration count such as `500x`. To fuzz one
target directly, use Go itself:

```sh
go test -run '^$' -fuzz '^FuzzRPCResponseRead$' -fuzztime 60s ./internal/fetch
```

A fuzz run explores inputs from that run only; a clean result is not proof
that no failing input exists.
