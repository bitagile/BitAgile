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
│   ├── stark-crypto-vm/              # Plonky3 BA-STARK-v1 fixed verifier & pluggable AIR circuits
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── verifier_kernel.rs    # Integer-only, <= 4 MB bounded FRI verifier
│   │       ├── air_plugin.rs         # Algorithm-as-AIR trait & air_vk_hash commitment builder
│   │       └── cisa_aggregator.rs    # Cross-input signature aggregation prover
│   └── bitagile-ffi/                 # Static library (libbitagile_verify.a) exposing C ABI
│       └── src/
│           └── lib.rs                # Panic-safe extern "C" verification entry points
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

1. `agile-primitives` is the foundational leaf crate; it must not depend on `agile-p2mr-wallet`, `stark-crypto-vm`, or `bitagile-ffi`.
2. `stark-crypto-vm` may depend on `agile-primitives` (for hash tags and error types) but must never depend on `agile-p2mr-wallet` or filesystem I/O in its `verifier_kernel` module.
3. `agile-p2mr-wallet` depends on `agile-primitives` (and optionally `stark-crypto-vm` for `0xc6` leaf commitments and proving).
4. `bitagile-ffi` depends only on `agile-primitives`, pure verification helpers from `p2mr_tree` (or a shared pure codec module), and `stark-crypto-vm::verifier_kernel`. Never link wallet disk storage (`counter_store`) into `bitagile-ffi`.

---

## Naming Conventions

- **Crate names**: `kebab-case` (`agile-primitives`, `agile-p2mr-wallet`, `stark-crypto-vm`, `bitagile-ffi`).
- **Rust modules & files**: `snake_case.rs`. Keep each cryptographic family in its own module (`schnorr_secp.rs`, `lattice_pqc.rs`, `hash_shrimps.rs`).
- **Tagged hashes**: Centralize all BIP-340-style domain tags as `pub const TAG_*: &[u8]` constants (e.g., `b"TapLeaf"` (BIP-360 / BIP-341 tag, never a BitAgile-specific leaf tag), `b"TapBranch"`, `b"BitAgile/PK"`, `b"BitAgile/AIR-VK-v1"`). Never inline magic hash tag strings across call sites.
- **FFI symbols**: Prefix every exported C symbol with `bitagile_` (e.g., `bitagile_verify_p2mr_witness`, `bitagile_verify_stark_proof`).
