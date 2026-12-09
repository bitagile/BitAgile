# PRD: Sprint 1 — Orthogonal Crypto Primitives & BIP-AgileHD P2MR Wallet Core

## Goal & User Value

Deliver the foundational Rust cryptographic core (`crates/agile-primitives`) and multi-assumption wallet/routing engine (`crates/agile-p2mr-wallet`) for **BitAgile**, proving that a single BIP-39 mnemonic can deterministically generate a single Witness v2 `Pay-to-Merkle-Root (P2MR)` (`bc1z...` / `bcrt1z...`) Bitcoin address capable of seamless, zero-address-change failover across orthogonal cryptographic hardness assumptions (`secp256k1` Schnorr, Lattice PQC, and Pure Symmetric-Hash PQC) under `S0 -> S1 -> S2` lifecycle circuit-breaker transitions.

## Background & Confirmed Repository Facts

- Authoritative protocol specifications reside in `docs/specs/00-architecture-overview.md`, `docs/specs/01-bip-agile-p2mr-and-hd-wallet.md`, `docs/specs/02-lifecycle-circuit-breaker.md`, and `docs/specs/04-mvp-engineering-spec.md`.
- Workspace coding, determinism, error-handling, and anti-rollback persistence standards are codified in `.trellis/spec/backend/`.
- No Rust `Cargo.toml` or `crates/` directory exists yet; Sprint 1 initializes the workspace from a clean slate.

## Child-Task Map & Explicit Execution Ordering

Per Trellis parent/child conventions, this parent task owns source requirements and cross-child integration gates, while implementation proceeds sequentially through three independently verifiable child tasks:

1. **`12-09-s1a-agile-primitives`** *(No prerequisite child tasks)*: Initialize the root Cargo workspace and implement `crates/agile-primitives` (`AgileCryptoSuite` trait, `HardnessAssumption`, `SuiteLifecycleState`, Spec 01 §3.2 seed-based deterministic keygen, `0xc0` Schnorr, `0xc2` Lattice `ML-DSA-44`, and `0xc4` Symmetric-Hash `SLH-DSA-SHA2-128s`; FN-DSA and SHRIMPS/SHRINCS deferred by user decision 2026-12-09).
2. **`12-09-s1b-p2mr-hd-tree`** *(Requires `12-09-s1a-agile-primitives` completed)*: Implement `BIP-AgileHD` all-hardened `HMAC-SHA512` key derivation (`m/360'/coin'/account'/suite_family'/role'/index'`) and Witness v2 `P2MR` Merkle tree builder (`>= 2` distinct `HardnessAssumption` invariant), Bech32m address encoding, and constant-time compact (`1 + 32*m` byte) control-block verification in `crates/agile-p2mr-wallet`.
3. **`12-09-s1c-counter-wal-failover-router`** *(Requires `12-09-s1a-agile-primitives` and `12-09-s1b-p2mr-hd-tree` completed)*: Implement write-ahead `fsync` monotonic counter persistence (`counter_store.rs`) with anti-rollback `StatefulPathTainted` stateless fallback, plus `FailoverSelector` (`failover_router.rs`) supporting greedy minimum-vbyte `S0` selection, `S1` drain-only output enforcement, and `S2` circuit-broken bypass.

## Cross-Child Acceptance Criteria

1. **Deterministic End-to-End Vector Reproducibility**: Given a fixed 24-word BIP-39 test mnemonic, 1,000 consecutive runs produce byte-identical keys across all three orthogonal families (`0xc0`, `0xc2`, `0xc4`) and an identical `bc1z...` / `bcrt1z...` `P2MR` address.
2. **Orthogonality Enforcement**: Attempting to construct a production `P2MR` tree whose leaves belong to fewer than 2 distinct `HardnessAssumption` variants fails deterministically with `InsufficientOrthogonality`.
3. **Anti-Rollback Zero-Fund-Loss Guarantee**: Corrupting or rolling back the counter file of the test-only `MockStatefulSigner` triggers `CounterRollbackDetected` and permanently taints that key's stateful path. The spend still succeeds through the stateless `0xc4` SLH-DSA-SHA2-128s leaf.
4. **Zero-Address-Change `S0 -> S1 -> S2` Failover**: Across simulated transitions (`0xc0` `S0` -> `0xc0` `S1` drain-only -> `0xc0` `S2` disabled -> `0xc2` `S2` disabled), the wallet spends from the **exact same `P2MR` Merkle root** by switching control blocks and witness stacks from `0xc0` Schnorr to `0xc2` Lattice to `0xc4` Symmetric-Hash, while rejecting non-`P2MR` outputs during `S1` spends.
5. **Quality Gates**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` pass with zero warnings, zero floating-point instructions in verifier code paths, and redacted `Debug` implementations on all secret-bearing structs.

## Out of Scope (Deferred to Sprints 2–4)

- Plonky3 `BA-STARK-v1` `OP_STARK_VERIFY` (`0xc6`) circuit proving and cross-input aggregation (`crates/stark-crypto-vm`, Sprint 2).
- `crates/bitagile-ffi` static library export and Bitcoin Core C++ `interpreter.cpp` patch (`bitcoin-core-hook/`, Sprint 3).
- Python multi-node Regtest chaos harness (`tests/sim_algo_compromise.py`, Sprint 4).
