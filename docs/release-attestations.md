# Release attestations

[`release-attest.yml`](../.github/workflows/release-attest.yml) attests the
assets of a published GitHub release with
[`actions/attest`](https://github.com/actions/attest). A maintainer starts it
by hand with the release tag. For each run it:

- accepts only a version tag and refuses a draft release;
- downloads every asset and checks it with `sha256sum --check --strict
  SHA256SUMS`, requiring each asset other than `SHA256SUMS` to be listed
  exactly once;
- creates a SLSA build-provenance attestation over the listed names and
  digests. Sigstore signs it with the workflow's GitHub OIDC identity.

A run adds permanent, public entries to the Sigstore transparency log and the
repository's attestation store. Only this job receives the `id-token` and
`attestations` write permissions. Pull requests and pushes never run it.

## Verify a downloaded asset

`v0.1.0-rc2` was attested on 18 December 2026 by
[run 50304855992](https://github.com/edgepillar/zenon-spv/actions/runs/50304855992/attempts/1).
One attestation covers its three archives and three tested candidates, at
Rekor log index 4465707889. `SHA256SUMS` itself is not a subject: check the
files with it as usual, then verify each file. `v0.1.0-rc1` was published
before this workflow existed and is [not signed](STATUS.md), so the command
fails for its assets. For an attested release, name one of its assets:

```sh
gh attestation verify <asset-file> \
  --repo edgepillar/zenon-spv \
  --signer-workflow edgepillar/zenon-spv/.github/workflows/release-attest.yml
```

### Download on macOS

A browser marks each file that it downloads, and `tar` copies this mark to the
programs in an archive. The programs have no Apple signature, so macOS can
refuse to start them when they have the mark. `gh` and `curl` do not set it:

```sh
gh release download v0.1.0-rc2 --repo edgepillar/zenon-spv \
  --pattern '*darwin*' --pattern SHA256SUMS
```

## What it shows

A matching attestation shows that a run of this repository's `release-attest`
workflow saw exactly these bytes as an asset of the named release. Replacing a
release file without write access to the repository cannot produce one.

It is not provenance for the CI build that compiled the executables. The
workflow records when the assets were checked, not how they were made. To bind
an archive to its source and test run, use the CI manifest and
[the candidate archive checker](candidate-artifacts.md#select-and-check-a-ci-archive).
To check that the programs come from the source, [rebuild
them](candidate-artifacts.md#rebuild-the-programs).
It also does not establish an independent review of the release.
