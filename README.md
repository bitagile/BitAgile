# BitAgile: Cryptographic Agility and a Non-Confiscatory Lifecycle Circuit Breaker for Bitcoin

BitAgile is a protocol specification and reference middleware for cryptographic agility in Bitcoin. It is defined as a profile on top of BIP-360 (`P2MR`, Draft). A single activation soft fork introduces it. That fork defines the BitAgile leaf versions, `OP_CHECKAGILESIG`, `OP_STARK_VERIFY`, and the suite lifecycle state machine. After activation, new signature algorithms can be added as off-chain `0xc6` AIR/program plugins with no further consensus change. Suite deprecations (`S0 -> S1 -> S2`) are consensus-rule changes, scheduled through mechanisms that the activation fork pre-commits to. See [Spec 00 §2.1](./docs/specs/00-architecture-overview.md) for the exact list of what requires consensus changes.

## Project Pledges

- **No token, no fork, no protocol fees, no patents.** BitAgile proposes upgrades to Bitcoin. It is not a new coin and never will be.
- **Upstream first.** We contribute to existing proposals (BIP-360, BIP-361) and credit prior art.
- **Reproducible claims only.** Unmeasured or unsourced figures carry `[UNMEASURED]` or `[CITATION NEEDED]` tags.
- **Open and disclosed.** Permissive licenses, open contribution under a DCO, and public funding and affiliation disclosure ([`docs/FUNDING.md`](./docs/FUNDING.md)).

See [`docs/credibility-plan.md`](./docs/credibility-plan.md) and [`docs/influence-plan.md`](./docs/influence-plan.md).

## Design Goals

1. **Gradual post-quantum (PQC) migration with transparent failover.** BitAgile builds on the Witness v2 `Pay-to-Merkle-Root (P2MR)` output and on orthogonal key derivation from one mnemonic (`BIP-AgileHD`). Each receive address commits to several spend leaves that rely on orthogonal (independent hardness assumptions) cryptography: elliptic curve, structured lattice, hash-only signatures, and an optional STARK-virtualized leaf. Day-to-day spends use the cheapest leaf that is still safe. When a threat materializes, the wallet switches spend paths automatically. Users don't have to move UTXOs ahead of time or change addresses.
2. **Algorithm plug-ins after activation.** A fixed on-chain verifier for hash-based proofs (`OP_STARK_VERIFY`) turns new signature algorithms into off-chain arithmetic circuits (Algorithm-as-AIR plugins). Once the activation soft fork is in place, new algorithms can be deployed without another soft fork. The same verifier enables cross-input post-quantum signature aggregation (CISA-PQ). Exactly what a fixed verifier must take as input to accept arbitrary AIRs is still open; see Spec 03.
3. **A non-confiscatory three-state circuit breaker (`S0 -> S1 -> S2`).** This addresses the weakest-link problem of a fungible currency. When any underlying algorithm shows a theoretical weakness or a practical break, drain-only isolation (S1) and then bare-signature disablement (S2) take it out of service. Holders keep a recovery path through an orthogonal leaf or through seed-preimage rescue (Seed-Lifting). The protocol never confiscates outputs that have a rescue path. The one stated exception is non-HD, randomly generated outputs whose public key is already exposed and that were not migrated before S2 (chiefly early `P2PK`). These are frozen at S2 because otherwise they would remain quantum-forgeable. See Spec 00, invariant I4, and Spec 02 §3.

## Roadmap

See [`docs/roadmap.md`](./docs/roadmap.md) (Revision 1: adoption-oriented MVP).

## Specification Index (`docs/specs/`)

| Spec | Scope |
| :--- | :--- |
| [`00-architecture-overview.md`](./docs/specs/00-architecture-overview.md) | Threat model, the five design invariants, what requires consensus changes, layered architecture, terminology, and prior art (BIP-360, BIP-361, SHRINCS/SHRIMPS, Seed-Lifting work) |
| [`01-bip-agile-p2mr-and-hd-wallet.md`](./docs/specs/01-bip-agile-p2mr-and-hd-wallet.md) | BitAgile profile of BIP-360 `P2MR` outputs, the `leaf_version` cipher suite registry, `BIP-AgileHD` orthogonal derivation from one seed, the default tree layout, and anti-rollback wallet routing |
| [`02-lifecycle-circuit-breaker.md`](./docs/specs/02-lifecycle-circuit-breaker.md) | The `S0 / S1 / S2` suite lifecycle circuit breaker, the two-dimensional verification-cost (DoS) budget, and the Seed-Lifting rescue protocol for legacy outputs |
| [`03-stark-crypto-vm.md`](./docs/specs/03-stark-crypto-vm.md) | The fixed `OP_STARK_VERIFY` verifier, the Algorithm-as-AIR plugin model, and the cross-input aggregation size model |
| [`04-mvp-engineering-spec.md`](./docs/specs/04-mvp-engineering-spec.md) | Phase 1 MVP module layout (Rust workspace plus a minimal Bitcoin Core C++ verification hook), core trait/FFI contracts, chaos tests, and acceptance gates |

## Repository Layout

```text
BitAgile/
├── docs/
│   └── specs/                 # Protocol and engineering specifications (current deliverable)
├── crates/                    # Phase 1 MVP Rust workspace (not yet initialized)
│   ├── agile-primitives/      # Unified cipher suite abstraction (secp256k1 / FN-DSA / ML-DSA / SHRIMPS)
│   ├── agile-p2mr-wallet/     # BIP-AgileHD key tree, P2MR construction, transparent failover selector
│   ├── stark-crypto-vm/       # Plonky3-based signature-circuit adapters and aggregation prover
│   └── bitagile-ffi/          # C-FFI verification boundary for the Bitcoin Core hook
├── inquisition/              # Bitcoin Inquisition (signet) patches: BIP-360 port, then BitAgile rules (not yet initialized)
├── tools/                    # Standalone tools, e.g. exposure-scanner (not yet initialized)
└── tests/                     # Deterministic test vectors and algorithm-compromise chaos scripts (not yet initialized)
```

## Status

All specifications are drafts (`Draft v0.2.0`). Every performance and size figure that has not been measured or sourced carries an `[UNMEASURED — Phase 1]` or `[CITATION NEEDED]` tag. The Chinese-language originals of these documents remain available in git history.

**Not for use with real funds.** Nothing here has been audited. P2MR outputs must not be created on mainnet before BIP-360 activates. See [`SECURITY.md`](./SECURITY.md).

## License

- **Code** (`crates/`, `tools/`, `research/`, `inquisition/`, `tests/`, and any other code) is dual-licensed under either the [MIT license](./LICENSE-MIT) or the [Apache License, Version 2.0](./LICENSE-APACHE), at your option.
- **Specifications and BIP drafts** (`docs/`) are licensed under the [BSD 3-Clause License](./docs/LICENSE-BSD-3-Clause), following the bitcoin/bips convention.

Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in this project is licensed as above, with no additional terms or conditions. Contributions require a DCO sign-off ([`CONTRIBUTING.md`](./CONTRIBUTING.md)). Participation is governed by the [Code of Conduct](./CODE_OF_CONDUCT.md).
