# Directory Structure

> Cargo workspace organization, module boundaries, and dependency rules for BitAgile.

---

## Overview

BitAgile separates pure deterministic consensus verification from stateful wallet key management and C++ node integration using a multi-crate Cargo workspace plus an isolated C++ hook directory.

---

## Directory Layout

```text
BitAgile/
├── Cargo.toml                        # Workspace root (resolver = "2")
├── docs/
│   └── specs/                        # Protocol & engineering specifications (00..04)
├── crates/
│   ├── agile-primitives/             # Pure cryptographic suite traits & backend adapters
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── error.rs              # Primitive-level error enums
│   │       ├── suite.rs              # AgileCryptoSuite trait, HardnessAssumption, SuiteLifecycleState
│   │       ├── schnorr_secp.rs       # 0xc0 secp256k1 Schnorr adapter
│   │       ├── lattice_pqc.rs        # 0xc2 FN-DSA-512 / ML-DSA-44 adapters
│   │       └── hash_shrimps.rs       # 0xc4 SHRIMPS stateful + SLH-DSA stateless fallback adapters
│   ├── agile-p2mr-wallet/            # BIP-AgileHD derivation, P2MR tree builder, counter WAL, router
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── hd_derivation.rs      # All-hardened HMAC-SHA512 + SHAKE256 domain-separated DRBG
│   │       ├── p2mr_tree.rs          # Witness v2 Merkle root & compact control block codec
│   │       ├── counter_store.rs      # Atomic write-ahead monotonic counter lock for 0xc4
│   │       └── failover_router.rs    # S0/S1/S2 health-aware leaf selector & S1 drain output builder
│   └── bitagile-ffi/                 # Static library (libbitagile_verify.a) exposing C ABI
│       └── src/
│           └── lib.rs                # Panic-safe extern "C" verification entry points
├── research/
│   └── stark-spike/                  # Phase 1 STARK spike: research only, own [workspace]s, never a dependency of crates/
├── bitcoin-core-hook/                # Minimal (< 600 LOC) Bitcoin Core Regtest Witness v2 patch
│   ├── include/
│   │   └── bitagile_ffi.h            # C/C++ header matching bitagile-ffi ABI
│   └── bitagile_verify_patch.diff
└── tests/
    ├── vectors/                      # Cross-platform deterministic JSON test vectors
    └── sim_algo_compromise.py        # End-to-end black-swan algorithm compromise simulation
```

---

## Dependency DAG Rules

Strict one-way crate dependencies prevent bloating the consensus verifier with wallet I/O dependencies:

1. `agile-primitives` is the foundational leaf crate; it must not depend on `agile-p2mr-wallet` or `bitagile-ffi`.
2. `agile-p2mr-wallet` depends on `agile-primitives`.
3. `bitagile-ffi` depends only on `agile-primitives` and pure verification helpers from `p2mr_tree` (or a shared pure codec module). Never link wallet disk storage (`counter_store`) into `bitagile-ffi`.
4. Nothing under `crates/` depends on `research/`. The root workspace excludes it (`exclude = ["research"]`). STARK / `0xc6` work is research only (Spec 03, ADR 0001); there is no `stark-crypto-vm` crate in v1.

---

## Naming Conventions

- **Crate names**: `kebab-case` (`agile-primitives`, `agile-p2mr-wallet`, `bitagile-ffi`).
- **Rust modules & files**: `snake_case.rs`. Keep each cryptographic family in its own module (`schnorr_secp.rs`, `lattice_pqc.rs`, `hash_shrimps.rs`).
- **Tagged hashes**: Centralize all BIP-340-style domain tags as `pub const TAG_*: &[u8]` constants (e.g., `b"TapLeaf"` (BIP-360 / BIP-341 tag, never a BitAgile-specific leaf tag), `b"TapBranch"`, `b"BitAgile/PK"`). Never inline magic hash tag strings across call sites.
- **FFI symbols**: Prefix every exported C symbol with `bitagile_` (e.g., `bitagile_verify_p2mr_witness`).
