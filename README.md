# BitAgile: Cryptographic Agility and a Non-Confiscatory Lifecycle Circuit Breaker for Bitcoin

BitAgile is a protocol specification and reference middleware for cryptographic agility in Bitcoin. It is defined as a profile on top of BIP-360 (`P2MR`, Draft). A single activation soft fork introduces it. That fork defines leaf versions `0xc2` (lattice) and `0xc4` (hash-only), `OP_CHECKAGILESIG`, the suite lifecycle state machine, and the verification-cost budget. Retiring a suite (`S0 -> S1 -> S2`) then needs no new BIP, only the scheduled or canary transition that the activation fork pre-commits to. Adding a suite needs its own soft fork, which reuses the same registry and lifecycle. A proof-verifier leaf (`0xc6`, `OP_STARK_VERIFY`) was considered, measured in Phase 1, and is not part of the v1 proposal ([ADR 0001](./docs/adr/0001-stark-verifier-architecture.md)). See [Spec 00 §2.1](./docs/specs/00-architecture-overview.md) for the exact list of what requires consensus changes.

## Project Pledges

- **No token, no fork, no protocol fees, no patents.** BitAgile proposes upgrades to Bitcoin. It is not a new coin and never will be.
- **Upstream first.** We contribute to existing proposals (BIP-360, BIP-361) and credit prior art.
- **Reproducible claims only.** Unmeasured or unsourced figures carry `[UNMEASURED]` or `[CITATION NEEDED]` tags.
- **Open and disclosed.** Permissive licenses, open contribution under a DCO, and public funding and affiliation disclosure ([`docs/FUNDING.md`](./docs/FUNDING.md)).

See [`docs/credibility-plan.md`](./docs/credibility-plan.md) and [`docs/influence-plan.md`](./docs/influence-plan.md).

## Design Goals

1. **Gradual post-quantum (PQC) migration with transparent failover.** BitAgile builds on the Witness v2 `Pay-to-Merkle-Root (P2MR)` output and on orthogonal key derivation from one mnemonic (`BIP-AgileHD`). Each receive address commits to several spend leaves that rely on orthogonal (independent hardness assumptions) cryptography: elliptic curve, structured lattice, and hash-only signatures. Day-to-day spends use the cheapest leaf that is still safe. When a threat materializes, the wallet switches spend paths automatically. Users don't have to move UTXOs ahead of time or change addresses.
2. **A reusable lifecycle framework.** One activation fork defines the suite registry and the lifecycle rules. Retiring any suite, including future post-quantum ones, reuses that framework without a new BIP. Adding a suite (a new `alg_tag` or leaf version) is a soft fork of its own that plugs into the same registry and lifecycle. A proof-verifier leaf that would have made new suites pure data was measured in Phase 1 and is kept as research only (Spec 03; [`research/stark-spike/README.md`](./research/stark-spike/README.md)).
3. **A three-state circuit breaker (`S0 -> S1 -> S2`) that is non-confiscatory wherever a rescue path exists.** This addresses the weakest-link problem of a fungible currency. When any underlying algorithm shows a theoretical weakness or a practical break, drain-only isolation (S1) and then bare-signature disablement (S2) take it out of service. At S2, holders keep a spend path through an orthogonal leaf of the same P2MR tree, or, for legacy outputs whose public key was never exposed, through Commit-Delay-Reveal. The stated exception: outputs whose public key is already exposed on chain (P2PK, P2TR key path, reused addresses, revealed scripts) and that were not migrated before S2 have no rescue path in v1 and are frozen at S2, because they are quantum-forgeable. The mitigations are a long drain-only window in S1, and the fact that a freeze is not a burn: a later soft fork adding a rescue verifier can restore a spending path for HD-derived outputs. See Spec 00, invariant I4, and Spec 02 §3.

## Roadmap

See [`docs/roadmap.md`](./docs/roadmap.md) (Revision 1: adoption-oriented MVP).

## Specification Index (`docs/specs/`)

| Spec | Scope |
| :--- | :--- |
| [`00-architecture-overview.md`](./docs/specs/00-architecture-overview.md) | Threat model, the five design invariants, what requires consensus changes, layered architecture, terminology, and prior art (BIP-360, BIP-361, SHRINCS/SHRIMPS, Seed-Lifting work) |
| [`01-bip-agile-p2mr-and-hd-wallet.md`](./docs/specs/01-bip-agile-p2mr-and-hd-wallet.md) | BitAgile profile of BIP-360 `P2MR` outputs, the `leaf_version` cipher suite registry, `BIP-AgileHD` orthogonal derivation from one seed, the default tree layout, and anti-rollback wallet routing |
| [`02-lifecycle-circuit-breaker.md`](./docs/specs/02-lifecycle-circuit-breaker.md) | The `S0 / S1 / S2` suite lifecycle circuit breaker, the two-dimensional verification-cost (DoS) budget, the S2 rescue paths for legacy outputs (Commit-Delay-Reveal; Seed-Lifting as a future mechanism), and the I4 exception |
| [`03-stark-crypto-vm.md`](./docs/specs/03-stark-crypto-vm.md) | **Research, not part of the v1 activation proposal.** A possible future proof-verifier leaf (`0xc6`): verifier profile, plugin model, and aggregation model, annotated with Phase 1 measurements |
| [`04-mvp-engineering-spec.md`](./docs/specs/04-mvp-engineering-spec.md) | MVP module layout, core trait/FFI contracts, chaos tests, and acceptance gates |

Decision records live in [`docs/adr/`](./docs/adr/). [ADR 0001](./docs/adr/0001-stark-verifier-architecture.md) records why `0xc6` is not in the v1 proposal.

## Repository Layout

```text
BitAgile/
├── docs/
│   ├── specs/                 # Protocol and engineering specifications (current deliverable)
│   └── adr/                   # Architecture decision records
├── crates/                    # MVP Rust workspace (not yet initialized)
│   ├── agile-primitives/      # Unified cipher suite abstraction (secp256k1 / FN-DSA / ML-DSA / SHRIMPS)
│   ├── agile-p2mr-wallet/     # BIP-AgileHD key tree, P2MR construction, transparent failover selector
│   └── bitagile-ffi/          # C-FFI verification boundary for the Bitcoin Core hook
├── research/
│   └── stark-spike/           # Phase 1 STARK feasibility spike: benchmarks, results, go/no-go memo (not a crate dependency)
├── inquisition/              # Bitcoin Inquisition (signet) patches: BIP-360 port, then BitAgile rules (not yet initialized)
├── tools/                    # Standalone tools, e.g. exposure-scanner (not yet initialized)
└── tests/                     # Deterministic test vectors and algorithm-compromise chaos scripts (not yet initialized)
```

## Status

Specs 00–02 and 04 are drafts (`Draft v0.3.0`, 2026-12-11, revised after ADR 0001). Spec 03 is a research document (`Research v0.3.0`). Every performance and size figure that has not been measured or sourced carries an `[UNMEASURED — Phase 1]` or `[CITATION NEEDED]` tag; figures measured in Phase 1 carry a `[MEASURED Phase 1: …]` annotation that cites `research/stark-spike/results/results.csv`. The Chinese-language originals of these documents remain available in git history.

**Not for use with real funds.** Nothing here has been audited. P2MR outputs must not be created on mainnet before BIP-360 activates. See [`SECURITY.md`](./SECURITY.md).

## License

- **Code** (`crates/`, `tools/`, `research/`, `inquisition/`, `tests/`, and any other code) is dual-licensed under either the [MIT license](./LICENSE-MIT) or the [Apache License, Version 2.0](./LICENSE-APACHE), at your option.
- **Specifications and BIP drafts** (`docs/`) are licensed under the [BSD 3-Clause License](./docs/LICENSE-BSD-3-Clause), following the bitcoin/bips convention.

Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in this project is licensed as above, with no additional terms or conditions. Contributions require a DCO sign-off ([`CONTRIBUTING.md`](./CONTRIBUTING.md)). Participation is governed by the [Code of Conduct](./CODE_OF_CONDUCT.md).
