# Security policy

## Supported versions

| Version | Status |
|---|---|
| `main` | Fixes land here first. |
| [`v0.1.0-rc4`](https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc4) | Current preview pre-release. Fixes ship in the next release. |
| [`v0.1.0-rc3`](https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc3), [`v0.1.0-rc2`](https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc2) and [`v0.1.0-rc1`](https://github.com/edgepillar/zenon-spv/releases/tag/v0.1.0-rc1) | Superseded by rc4 and not updated. A hostile node can make them [use several gigabytes of memory](fetch-bundle.md#input-bounds). |

No production release exists yet.

## Report a vulnerability

Report privately through GitHub: open the repository's **Security** tab and
choose **Report a vulnerability**. If that option is not available, open an
issue that asks for a private contact and contains no details of the problem.

Include the affected version or commit, the platform, steps or inputs that
reproduce the problem, and its impact. Synthetic inputs are preferred. Do not
include private keys, credentials or other people's data.

## In scope

- An `ACCEPT` that the documented guarantees do not support, or a missed
  `REJECT` or `REFUSED`, under the [verification contract](verification-contract.md).
- Resource use beyond the documented input bounds, crashes or hangs on
  untrusted bundles, RPC responses or state files.
- Checkpoint and state-file handling that loses or corrupts trusted state.
- A release asset that does not match its source, CI manifest, `SHA256SUMS` or
  attestation.

## Out of scope

- Consequences of trust inputs the operator selects, such as the anchor,
  protocol profile, producer schedule and peers. The
  [trust model](trust-model.md) describes what they assume.
- Claims the documentation already excludes, such as canonicality, finality
  or state values.
- Experimental and research tracks, unless they affect the native verifier.
