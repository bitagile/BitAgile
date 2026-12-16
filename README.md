# BitAgile: Cryptographic Agility and a Non-Confiscatory Lifecycle Circuit Breaker for Bitcoin

BitAgile is a protocol specification and reference middleware for cryptographic agility in Bitcoin. It is defined as a profile on top of BIP-360 (`P2MR`, Draft). A single activation soft fork introduces it. Under `Draft v0.3.1` ([ADR 0002](./docs/adr/0002-p2mr-leaf-version-renumbering.md)), that fork defines default leaf versions `0xc8` (lattice, ML-DSA-44) and `0xca` (hash-only, SLH-DSA-SHA2-128s) alongside classical `0xc0` (retaining `0xc2`/`0xc4` as an explicit `legacy_v030` profile for BIP-441 namespace compatibility), `OP_CHECKAGILESIG`, the suite lifecycle state machine, and the verification-cost budget. Retiring a suite (`S0 -> S1 -> S2`) then needs no new BIP, only the scheduled or canary transition that the activation fork pre-commits to. Adding a suite needs its own soft fork, which reuses the same registry and lifecycle. A proof-verifier leaf (`0xc6`, `OP_STARK_VERIFY`) was considered, measured in Phase 1, and is not part of the v1 proposal ([ADR 0001](./docs/adr/0001-stark-verifier-architecture.md)). See [Spec 00 §2.1](./docs/specs/00-architecture-overview.md) for the exact list of what requires consensus changes.

## Project Pledges

- **No token, no fork, no protocol fees, no patents.** BitAgile proposes upgrades to Bitcoin. It is not a new coin and never will be.
- **Upstream first.** We contribute to existing proposals (BIP-360, BIP-361) and credit prior art.
- **Reproducible claims only.** Unmeasured or unsourced figures carry `[UNMEASURED]` or `[CITATION NEEDED]` tags.
- **Open and disclosed.** Permissive licenses, open contribution under a DCO, and public funding and affiliation disclosure ([`docs/FUNDING.md`](./docs/FUNDING.md)).

See [`docs/credibility-plan.md`](./docs/credibility-plan.md) and [`docs/influence-plan.md`](./docs/influence-plan.md).

## Design Goals

1. **Gradual post-quantum (PQC) migration with transparent failover.** BitAgile builds on the Witness v2 `Pay-to-Merkle-Root (P2MR)` output and on orthogonal key derivation from one mnemonic (`BIP-AgileHD`). Each receive address commits to several spend leaves that rely on orthogonal (independent hardness assumptions) cryptography: elliptic curve (`0xc0`), structured lattice (`0xc8`), and hash-only (`0xca`) signatures. Day-to-day spends use the cheapest leaf that is still safe. When a threat materializes, the wallet switches spend paths automatically. Users don't have to move UTXOs ahead of time or change addresses.
2. **A reusable lifecycle framework.** One activation fork defines the suite registry and the lifecycle rules. Retiring any suite, including future post-quantum ones, reuses that framework without a new BIP. Adding a suite (a new `alg_tag` or leaf version) is a soft fork of its own that plugs into the same registry and lifecycle. A proof-verifier leaf that would have made new suites pure data was measured in Phase 1 and is kept as research only (Spec 03; [`research/stark-spike/README.md`](./research/stark-spike/README.md)).
3. **A three-state circuit breaker (`S0 -> S1 -> S2`) that is non-confiscatory wherever a rescue path exists.** This addresses the weakest-link problem of a fungible currency. When any underlying algorithm shows a theoretical weakness or a practical break, drain-only isolation (S1) and then bare-signature disablement (S2) take it out of service. At S2, holders keep a spend path through an orthogonal leaf of the same P2MR tree, or, for legacy outputs whose public key was never exposed, through Commit-Delay-Reveal. The stated exception: outputs whose public key is already exposed on chain (P2PK, P2TR key path, reused addresses, revealed scripts) and that were not migrated before S2 have no rescue path in v1 and are frozen at S2, because they are quantum-forgeable. The mitigations are a long drain-only window in S1, and the fact that a freeze is not a burn: a later soft fork adding a rescue verifier can restore a spending path for HD-derived outputs. See Spec 00, invariant I4, and Spec 02 §3.

## Quickstart: Reproducible Local Signet Demo

Verify the full stack locally (container pinning, BIP-325 Signet isolation, faucet security suite, 3-stage `Dockerfile.signet` build on Bitcoin Inquisition 29.x, 3-node `signer`/`seed-1`/`verifier` topology with live `getbitagileinfo`, and the 4-epoch three-break failover drill with zero address change):

```bash
# Offline / zero-Docker preflight check
bash scripts/reproduce_signet_demo.sh --dry-run

# Full 3-node Docker Signet + 4-epoch three-break chaos rehearsal
bash scripts/reproduce_signet_demo.sh --local
```

## Roadmap

See [`docs/roadmap.md`](./docs/roadmap.md) (Revision 1: adoption-oriented MVP).

## Specification Index (`docs/specs/`)

| Spec | Scope |
| :--- | :--- |
| [`00-architecture-overview.md`](./docs/specs/00-architecture-overview.md) | Threat model, the five design invariants, what requires consensus changes, layered architecture, terminology, and prior art (BIP-360, BIP-361, SHRINCS/SHRIMPS, Seed-Lifting work) |
| [`01-bip-agile-p2mr-and-hd-wallet.md`](./docs/specs/01-bip-agile-p2mr-and-hd-wallet.md) | BitAgile profile of BIP-360 `P2MR` outputs, the `leaf_version` cipher suite registry (`0xc0`/`0xc8`/`0xca`), `BIP-AgileHD` orthogonal derivation from one seed, the default tree layout, and anti-rollback wallet routing |
| [`02-lifecycle-circuit-breaker.md`](./docs/specs/02-lifecycle-circuit-breaker.md) | The `S0 / S1 / S2` suite lifecycle circuit breaker, the two-dimensional verification-cost (DoS) budget, the S2 rescue paths for legacy outputs (Commit-Delay-Reveal; Seed-Lifting as a future mechanism), and the I4 exception |
| [`03-stark-crypto-vm.md`](./docs/specs/03-stark-crypto-vm.md) | **Research, not part of the v1 activation proposal.** A possible future proof-verifier leaf (`0xc6`): verifier profile, plugin model, and aggregation model, annotated with Phase 1 measurements |
| [`04-mvp-engineering-spec.md`](./docs/specs/04-mvp-engineering-spec.md) | MVP module layout, core trait/FFI contracts, chaos tests, and acceptance gates |

Decision records live in [`docs/adr/`](./docs/adr/):
- [ADR 0001](./docs/adr/0001-stark-verifier-architecture.md) records why `0xc6` is not in the v1 proposal.
- [ADR 0002](./docs/adr/0002-p2mr-leaf-version-renumbering.md) records the v0.3.1 P2MR leaf-version renumbering (`0xc8`/`0xca` default, `0xc2`/`0xc4` `legacy_v030`) for BIP-441 compatibility.

## Repository Layout

```text
BitAgile/
├── docs/
│   ├── specs/                 # Protocol and engineering specifications (Draft v0.3.1)
│   ├── adr/                   # Architecture decision records (ADR 0001, ADR 0002)
│   ├── bips/                  # Standalone Suite Lifecycle BIP draft
│   └── benchmarks/            # Cross-platform VCU & hardware SHA-2 benchmark reports
├── crates/                    # Rust workspace (BIP-360 + BitAgile v0.3.1, hardware SHA-2)
│   ├── agile-primitives/      # Unified cipher suite abstraction (Schnorr / ML-DSA-44 / SLH-DSA-128s)
│   ├── agile-p2mr-wallet/     # BIP-AgileHD key tree, P2MR construction, transparent failover selector
│   └── bitagile-ffi/          # Reproducible C-FFI static verifier (`libbitagile_verify.a`)
├── research/
│   └── stark-spike/           # Phase 1 STARK feasibility spike: benchmarks, results, go/no-go memo
├── inquisition/               # Bitcoin Inquisition 29.x patches (0001..0003), Dockerfile.signet, faucet & ASan harness
├── scripts/                   # One-command Signet reproduction kit (`reproduce_signet_demo.sh`) & CI helpers
├── tools/                     # Standalone tools, including `exposure-scanner` CLI
├── tests/                     # Cross-language golden vectors and 4-epoch three-break chaos rehearsal
└── results/                   # Reproducible chaos rehearsal & VCU calibration benchmark artifacts
```

## Status

Specs 00–02 and 04 are **`Draft v0.3.1`** (updated after [ADR 0001](./docs/adr/0001-stark-verifier-architecture.md) and [ADR 0002](./docs/adr/0002-p2mr-leaf-version-renumbering.md)); Spec 03 is a research document (`Research v0.3.0`). Sprints 1, 3′, and 4′, Track L (Suite Lifecycle BIP draft), Track M (`exposure-scanner` CLI), and cross-platform CI (`x86_64-linux` SHA-NI + `aarch64-macos` ARMv8 `+sha2` reproducible static library and consensus parity gates) are merged on `main`, and the local 3-node Docker Signet reproduction kit is verified end-to-end. Public Signet VPS deployment and external mailing-list/upstream-PR outreach remain gated on explicit maintainer sign-off. The Chinese-language originals of the early specifications remain available in git history.

**Not for use with real funds.** Nothing here has been audited. P2MR outputs must not be created on mainnet before BIP-360 activates. See [`SECURITY.md`](./SECURITY.md).

## License

- **Code** (`crates/`, `tools/`, `research/`, `inquisition/`, `tests/`, and any other code) is dual-licensed under either the [MIT license](./LICENSE-MIT) or the [Apache License, Version 2.0](./LICENSE-APACHE), at your option.
- **Specifications and BIP drafts** (`docs/`) are licensed under the [BSD 3-Clause License](./docs/LICENSE-BSD-3-Clause), following the bitcoin/bips convention.

Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in this project is licensed as above, with no additional terms or conditions. Contributions require a DCO sign-off ([`CONTRIBUTING.md`](./CONTRIBUTING.md)). Participation is governed by the [Code of Conduct](./CODE_OF_CONDUCT.md).
