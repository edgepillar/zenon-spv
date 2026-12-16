# Release procedure

This is the procedure that produced
[`v0.1.0-rc1`](https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc1).
Use it for later release candidates. Publishing remains a maintainer decision
at each step that makes something public.

## 1. Select the source

Choose a commit on `main` whose own push-event CI run passed every job,
including the native macOS and Windows jobs. Record the commit, the run ID and
the `go-vulnerability-scan` result for that commit. List the changes to
shipped code since the previously reviewed source.

## 2. Check the candidates

Before the run's artifacts expire after 14 days, download each
`tested-candidate-*` ZIP. Check each one against the SHA-256 that GitHub records
for the artifact. Compute the input fingerprint from a clean checkout of the
selected commit and check every candidate with
[`tools/check-candidate-archive.py`](candidate-artifacts.md#select-and-check-a-ci-archive),
run from that checkout. Resolve the commit through `proxy.golang.org` and
compare the module ZIP with the Git tree.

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

Update `STATUS.md` and the README with the release, and announce it where
reviewers follow the work.
