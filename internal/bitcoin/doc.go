// SPDX-License-Identifier: MIT

// Package bitcoin is an experimental, offline Bitcoin mainnet header-chain and
// transaction-binding verifier. It follows Bitcoin Core's header proof-of-work,
// difficulty-retarget, median-time-past and version-floor rules from a
// caller-selected checkpoint, and binds a transaction to a header's Merkle
// root at the depth fixed by the coinbase.
//
// No Zenon verifier, CLI command or public API uses this package. It parses no
// Zenon checkpoint commitment, fetches nothing, and selects no fork. A
// verified extension shows proof-of-work and rule consistency relative to the
// checkpoint; it does not establish that the checkpoint or its extension is
// the current most-work chain. See docs/bitcoin-header-conformance.md.
package bitcoin
