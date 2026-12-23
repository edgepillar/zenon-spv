# Independent host evidence for the v0.1.0-rc2 preview

[Issue #527](https://github.com/edgepillar/zenon-spv/issues/527) asks for
independent target-host evidence. Its
[current list](https://github.com/edgepillar/zenon-spv/issues/527#issuecomment-7930898555)
says what is still missing: Windows amd64, and macOS on Intel or Apple Silicon. This
page is about the [`v0.1.0-rc2`](https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc2) preview source
[`a834515`](https://github.com/edgepillar/zenon-spv/tree/a834515cc011455415b0b4018c30da15d0bf3eba).
For `v0.1.0-rc1`, use the
[rc1 version of this page](https://github.com/edgepillar/zenon-spv/blob/a834515cc011455415b0b4018c30da15d0bf3eba/docs/independent-host-evidence.md).
This page lists commands to run on your own machine, the results to expect
and what to share. You build and test from source with your own toolchain;
nothing here downloads the CI executables. The results are your local
observations, not signed attestations.

## Before you start

- Install Go 1.27.5. `go version` must print `go1.27.5`, because another
  release builds different executables. `GOTOOLCHAIN=local` stops Go from
  switching toolchains.
- Install Python 3 for the checker. CI uses 3.13.
- Install Git. The clone and `go mod download` need network access; the pilot
  itself runs offline on loopback fixtures.
- Allow about 1 GB of disk space. The pilot takes a few minutes with a cold
  build cache.
- On Windows, use PowerShell 7 (`pwsh`). Windows PowerShell 5.1 writes
  redirected output as UTF-16, which changes the saved report's bytes.

## Linux and macOS

```bash
git clone https://github.com/edgepillar/zenon-spv.git zenon-spv-rc2
cd zenon-spv-rc2
git checkout --detach a834515cc011455415b0b4018c30da15d0bf3eba
export GOTOOLCHAIN=local GOWORK=off GOFLAGS=
go version
go mod download
go mod verify
```

The pilot runs for a few minutes. It writes to files, so the terminal stays silent:

```bash
work="$(mktemp -d)"
candidate="$work/candidate"
go run ./tools/offline-pilot --export-binaries "$candidate" > "$work/report.json" 2> "$work/pilot.stderr"
echo "pilot exit $?"
```

Check the exported programs and print the summary:

```bash
python3 -I -B tools/check-exported-candidate.py --require-skip-ledger --directory "$candidate" \
  --expect-revision a834515cc011455415b0b4018c30da15d0bf3eba \
  --expect-os "$(go env GOOS)" --expect-architecture "$(go env GOARCH)"
echo "checker exit $?"

python3 -I -c 'import json,sys; m=json.load(open(sys.argv[1])); s=m["source"]; print(json.dumps({"go":m["go_version"],"os":m["os"],"architecture":m["architecture"],"test_status":m["test_status"],"revision":s["revision"],"modified":s["modified"],"inputs_sha256":s["inputs_sha256"]}))' "$candidate/manifest.json"
```

The last step contacts two public nodes and is optional:

```bash
"$candidate/verify-mainnet-genesis" --timeout 60s \
  --peers https://my.hc1node.com:35997,https://node.zenonhub.io:35997
echo "genesis exit $?"
```

`--race` is optional. It needs a C toolchain, and CI uses it only on Linux.

## Windows amd64

In this block, `go run ./tools/offline-pilot` takes a few minutes. It writes to files,
so the terminal stays silent.

```powershell
git clone https://github.com/edgepillar/zenon-spv.git zenon-spv-rc2
Set-Location zenon-spv-rc2
git checkout --detach a834515cc011455415b0b4018c30da15d0bf3eba
$env:GOTOOLCHAIN = 'local'; $env:GOWORK = 'off'; $env:GOFLAGS = ''
go version
go mod download
go mod verify

$work = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $work | Out-Null
$candidate = Join-Path $work 'candidate'
go run ./tools/offline-pilot --export-binaries $candidate > (Join-Path $work 'report.json') 2> (Join-Path $work 'pilot.stderr')
"pilot exit $LASTEXITCODE"

python -I -B tools/check-exported-candidate.py --require-skip-ledger --directory $candidate `
  --expect-revision a834515cc011455415b0b4018c30da15d0bf3eba --expect-os windows --expect-architecture amd64
"checker exit $LASTEXITCODE"

$manifest = Get-Content -Raw (Join-Path $candidate 'manifest.json') | ConvertFrom-Json
[ordered]@{ go = $manifest.go_version; os = $manifest.os; architecture = $manifest.architecture
  test_status = $manifest.test_status; revision = $manifest.source.revision
  modified = $manifest.source.modified; inputs_sha256 = $manifest.source.inputs_sha256 } | ConvertTo-Json

& (Join-Path $candidate 'verify-mainnet-genesis.exe') --timeout 60s `
  --peers 'https://my.hc1node.com:35997,https://node.zenonhub.io:35997'
"genesis exit $LASTEXITCODE"
```

If `python` is not on `PATH`, use `py -3`. Check each exit code: a written
file or a quiet prompt does not mean the step succeeded.

## Expected results

- The pilot exits 0 and leaves the checkout unchanged (`git status` is
  empty).
- The checker exits 0 and prints `"status":"verified"` and `"binaries":7`.
  Linux and macOS report `"test_status":"passed"` with no skipped subtests.
  Windows reports `"passed_with_skips"` with the five subtests in the
  source's own skip ledger.
- The manifest reports `go1.27.5`, revision `a834515cc011455415b0b4018c30da15d0bf3eba`,
  `modified` false and input fingerprint
  `443580f12fa675f629d4ccf555e39b43cc274e73568ae012096ed3d85b8d11fe`. The
  fingerprint does not depend on the platform, because the repository
  checks these inputs out with LF line endings everywhere.
- The executable hashes can differ from the CI artifacts. Your clone has the
  release tag, which Go writes into the programs, and on Linux the host's C
  compiler adds code. The checker binds your build to the source and to your own
  test run. To compare the released macOS and Windows programs byte for byte,
  [rebuild them](candidate-artifacts.md#rebuild-the-programs). This needs only Go
  and Git, and its result is useful evidence too.
- The last step is optional and contacts two public RPC endpoints. It exits 0
  and reports that both peers match the embedded mainnet anchor
  `9e204601d1b7b1427fe12bc82622e610d8a6ad43c40abf020eb66e538bb8eeb0`. Agreement
  between two peers does not establish operator independence, canonical
  history or finality. Leave it out for an offline run.

## What to share

Reply on [issue #527](https://github.com/edgepillar/zenon-spv/issues/527) with:

- the OS version, CPU architecture and `go version`;
- each exit code;
- the checker line and the manifest summary;
- what you reviewed, and what you did not.

A failure or unexpected output is a useful result too. Then also share the last lines of
`pilot.stderr`, after you have removed paths and names. Otherwise keep that file, local
paths, usernames, endpoints you chose and raw diagnostics private, because they can
contain machine details.
