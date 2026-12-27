# Release procedure

This is the procedure that produced
[`v0.1.0-rc1`](https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc1),
[`v0.1.0-rc2`](https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc2),
[`v0.1.0-rc3`](https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc3)
and [`v0.1.0-rc4`](https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc4).
Use it for later release candidates. Publishing remains a maintainer decision
at each step that makes something public.

## 1. Select the source

Choose a commit on `main` whose own push-event CI run passed every job,
including the native macOS and Windows jobs. Record the commit, the run ID and
the `go-vulnerability-scan` result for that commit. List the changes to
shipped code since the previously reviewed source.

Dependency versions are part of that shipped code. The only module
dependency, `golang.org/x/sys`, is linked into the Windows `zenon-spv`
executable alone. rc1 to rc4 use v0.44.0, and govulncheck reports nothing for it.
Update it only for a reported vulnerability or a fix the code needs, and
review the update as part of the release delta. In December 2026 the newest
release that keeps the module's `go 1.25.0` floor was v0.47.0. Releases from
v0.48.0 declare `go 1.26.0`. Moving to them would raise the floor for every
module consumer, so that is a separate decision for a release.

## 2. Check the candidates

Before the run's artifacts expire after 14 days, download each
`tested-candidate-*` ZIP. Check each one against the SHA-256 that GitHub records
for the artifact. Compute the input fingerprint from a clean checkout of the
selected commit with the [documented program](offline-pilot.md#report-schema-2-and-historical-compatibility),
not from the candidates' own claims. Check every candidate with
[`tools/check-candidate-archive.py`](candidate-artifacts.md#select-and-check-a-ci-archive),
run from that checkout.

Resolve the commit through the Go proxy and compare the module with the checkout.
Only `.git` and the nested modules below `tools` may be missing from it:

```bash
MODULE=$(GOPROXY=https://proxy.golang.org go mod download -json \
  github.com/edgepillar/zenon-spv@"$SOURCE_REVISION" | jq -er .Dir)
diff -r "$MODULE" .
```

[Rebuild the programs](candidate-artifacts.md#rebuild-the-programs) for every
platform on a machine other than CI, and compare them with the candidates.

## 3. Package

Run [`tools/package-release.py`](candidate-artifacts.md#package-a-release)
with the selected digests, the fingerprint, the commit's timestamp as
`--source-date-epoch`, and that commit's `LICENSE` and `THIRD_PARTY_NOTICES`.
Run it twice into new directories and compare the outputs to confirm the
bytes are identical.

## 4. Tag and draft

Create an annotated tag `vX.Y.Z-rcN` at the selected commit and push it.
Pushing the tag is public and permanent: the Go module proxy and checksum
database record the version. Create a draft pre-release with every packaged
asset and `SHA256SUMS`. The notes should state the source, platforms and
minimums, how to verify, the evidence so far and the limits, including that
the files are not signed.

## 5. Verify and publish

Compare GitHub's per-asset digests with the local files. Publish the
pre-release without marking it latest. Download every asset anonymously
from the public URL and check `SHA256SUMS`. Resolve `@vX.Y.Z-rcN` through
the Go proxy.

## 6. Attest

Optionally run [`release-attest`](release-attestations.md) for the tag. It adds
permanent public transparency-log entries.

## 7. Record

Update `STATUS.md` and the README with the release. `git grep -n vX.Y.Z-rcN` with
the previous tag lists the other pages that name the current release: the
`SECURITY.md` table, `independent-host-evidence.md` with its commands and expected
results, `candidate-artifacts.md` with the commands of the rebuild, `accept-payments.md`
with the commit of the programs, `public-go-api.md`, `native-roadmap.md`,
`release-attestations.md` and `docs/README.md`. Sentences about a fix "after" the previous
release now belong to the new one. Announce the release where reviewers follow the work.
