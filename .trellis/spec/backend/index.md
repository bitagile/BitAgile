# BitAgile Backend & Cryptographic Core Guidelines

> Authoritative coding, consensus determinism, and C-FFI safety guidelines for the BitAgile Rust workspace and Bitcoin Core verification hook.

---

## Overview

BitAgile is a cryptographic agility middleware, wallet derivation protocol (`BIP-AgileHD`), and lifecycle circuit breaker (`S0 / S1 / S2`) for Bitcoin Witness v2 (`P2MR`). STARK proof verification (`OP_STARK_VERIFY`, leaf `0xc6`) is not part of v1; it is research only (Spec 03, ADR 0001). Because defects in cryptographic or consensus-adjacent code can cause chain splits, key leakage, or denial-of-service vulnerabilities, every implementation and review agent must enforce these rules strictly.

---

## Pre-Development Checklist

Before writing or modifying code in `crates/` or `bitcoin-core-hook/`:

1. Read the relevant protocol specification under `docs/specs/00-architecture-overview.md` through `docs/specs/04-mvp-engineering-spec.md`.
2. Confirm which crate owns the change according to [Directory Structure](./directory-structure.md) and ensure the crate dependency DAG remains acyclic (consensus verifier crates must never depend on wallet storage or CLI/RPC crates).
3. Verify whether the code runs in a **consensus/verifier path** (`p2mr_tree::verify`, `bitagile-ffi`, `bitcoin-core-hook`) or a **wallet path** (`hd_derivation`, `counter_store`, `failover_router`).
4. Check [Quality Guidelines](./quality-guidelines.md) for zero-float determinism, bounded allocation caps, constant-time comparisons, and orthogonal hardness checks.
5. Check [Error Handling](./error-handling.md) and [Database & Stateful Counter Guidelines](./database-guidelines.md) whenever touching FFI boundaries or stateful hash-based signature counters.

---

## Guidelines Index

| Guide | Description | Status |
|-------|-------------|--------|
| [Directory Structure](./directory-structure.md) | Cargo workspace layout, crate boundaries, and dependency DAG | Active |
| [Database & Stateful Counter Guidelines](./database-guidelines.md) | Atomic WAL persistence and anti-rollback locks for stateful hash counters | Active |
| [Error Handling](./error-handling.md) | Typed `thiserror` domains, consensus failure mapping, and FFI `catch_unwind` rules | Active |
| [Quality Guidelines](./quality-guidelines.md) | Consensus determinism, zero-float verifiers, bounded memory, and testing gates | Active |
| [Logging Guidelines](./logging-guidelines.md) | Zero-secret `tracing` rules, `Zeroize` discipline, and pure verifier silence | Active |

---

## Quality Check

Run all of the following gates before marking any implementation task ready for review:

- `cargo fmt --all -- --check` passes with zero diff.
- `cargo clippy --workspace --all-targets -- -D warnings` passes with zero warnings (including `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::float_arithmetic` in consensus verifier modules).
- `cargo test --workspace` passes 100% of unit tests, deterministic test vectors, and rollback/tamper negative tests.
- FFI boundary functions (`crates/bitagile-ffi`) wrap every `extern "C"` entry point in `std::panic::catch_unwind` and validate raw pointer nullability and byte-length ceilings prior to slice construction.
- No private key, mnemonic seed, `SHAKE256` DRBG stream, or raw witness secret is printed via `Debug`, `Display`, `println!`, or `tracing` macros.

---

**Language**: All `.trellis/spec/` guidelines are maintained in **English**.
