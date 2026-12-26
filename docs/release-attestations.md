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

## Verify the release files

You need [`gh`](https://cli.github.com) with a GitHub login, about 240 MB and a minute.
Start in an empty directory. First download the release and check its files against
its list:

```sh
gh release download v0.1.0-rc4 --repo edgepillar/zenon-spv
sha256sum -c SHA256SUMS 2> /dev/null || shasum -a 256 -c SHA256SUMS
```

Then check the attestation of each file:

```sh
for file in *.tar.gz *.zip; do
  gh attestation verify "$file" --repo edgepillar/zenon-spv \
    --signer-workflow edgepillar/zenon-spv/.github/workflows/release-attest.yml \
    > /dev/null && echo "$file: attested"
done
```

The first block must print `OK` and the second `attested` for all eight files. A changed
file fails with `HTTP 404`, because there is no attestation for its digest. An error such
as `operation timed out` or `public good verifier is not available` comes from a failed
download by `gh` and says nothing about the file: run the block again. If you did
not take part in this project, your result is useful evidence. Please post both lists
and `gh --version` on [#527](https://github.com/edgepillar/zenon-spv/issues/527), also
if something differs.

`v0.1.0-rc4` was attested on 26 December 2026 by
[run 51962309267](https://github.com/edgepillar/zenon-spv/actions/runs/51962309267/attempts/1), at Rekor
log index 4594129971. `v0.1.0-rc3` was attested on 24 December 2026 by
[run 51618565117](https://github.com/edgepillar/zenon-spv/actions/runs/51618565117/attempts/1).
For both, one attestation covers the four archives and four tested candidates, for rc3 at
Rekor log index 4578277465. `v0.1.0-rc2` was attested on 18 December 2026 by
[run 50304855992](https://github.com/edgepillar/zenon-spv/actions/runs/50304855992/attempts/1),
at Rekor log index 4465707889. `SHA256SUMS` itself is not a subject. `v0.1.0-rc1` was
published before this workflow existed and is [not signed](STATUS.md), so the second
block fails for its files.

### Download on macOS

A browser marks each file that it downloads, and `tar` copies this mark to the
programs in an archive. The programs have no Apple signature, so macOS can
refuse to start them when they have the mark. `gh` and `curl` do not set it:

```sh
gh release download v0.1.0-rc4 --repo edgepillar/zenon-spv \
  --pattern '*darwin*' --pattern SHA256SUMS
grep darwin SHA256SUMS | shasum -a 256 -c
```

`SHA256SUMS` lists all files of the release. Without `grep`, `shasum` reports every file
that you did not download as `FAILED open or read`.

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
