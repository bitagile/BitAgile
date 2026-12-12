# Handoff: Sprint 1C — Atomic Counter Anti-Rollback WAL & `S0/S1/S2` Failover Router

## 1. Summary

Completed Sprint 1 (`12-09-sprint1-primitives-p2mr-wallet`) inside `crates/agile-p2mr-wallet` by delivering:

- **Atomic write-ahead monotonic counter store (`counter_store.rs`)**: persists per-device `device_slot_id in [0, 1023]`, 128-bit `generation_uuid`, and per-key `(monotonic_counter, tainted)` records authenticated by constant-time `HMAC-SHA256` record + header tags. Enforces write-ahead durability (`temp file -> File::sync_all() -> std::fs::rename -> parent dir sync_all()`) before constructing the non-cloneable `CounterLease` capability token required by `MockStatefulSigner` (`#[cfg(any(test, feature = "test-mock-stateful"))]`). Any stale-snapshot rollback, MAC tamper, file truncation, missing record, or `generation_uuid` mismatch raises `AgileWalletError::CounterRollbackDetected`, permanently marks the key tainted, and transparently falls back to the stateless `0xc4` `SLH-DSA-SHA2-128s` leaf.
- **Lifecycle-aware `S0/S1/S2` spend router & 2D `VCU` validator (`failover_router.rs`)**: implements `SuiteHealthPolicy`, `FailoverSelector` (`select_spend_leaf`, `build_spend_package`, `build_self_healing_change_tree`, `sign_stateful_with_stateless_fallback`), `validate_spend_transaction_policy`, and the 5-step deterministic `verify_agile_transaction` verifier enforcing `S2` disablement (`SuiteDisabled`), `S1` Witness v2 `P2MR` drain-only output rules (`InvalidS1DrainOutput`, exempting `OP_RETURN`), constant-time Merkle inclusion, `<= 80,000 VCU` per-block ceiling (`VcuBudgetExceeded`), and integer-only cryptographic verification, with redacted `tracing` telemetry.
- **Deterministic Sprint 1 golden vectors & 4-epoch crisis integration test**: exports and verifies `tests/vectors/sprint1_p2mr_vectors.json` (zero secret keys on disk) and proves seamless zero-address-change failover across all 4 epochs on the identical `bcrt1z...` `P2MR` address (`bcrt1zqmarsszfz0kn5pdc3wz87c5vadj7v20stjk9qwy5fq2r2kl2ceqqmehmeh`).

## 2. Deliverables & Paths

- `Cargo.toml` / `Cargo.lock` — added `serde`, `serde_json`, `tracing`, and `tempfile` workspace dependencies.
- `crates/agile-p2mr-wallet/Cargo.toml` — added WAL/router dependencies and `test-mock-stateful` feature flag (enabled automatically in `[dev-dependencies]` for `cargo test --workspace`, disabled in default production builds).
- `crates/agile-p2mr-wallet/src/error.rs` — added `VcuBudgetExceeded` to `AgileWalletError`.
- `crates/agile-p2mr-wallet/src/counter_store.rs` — `DeviceSlotConfig`, `StorageAuthKey` (`Zeroizing` + `"<REDACTED>"` `Debug`), linear `CounterLease`, `AtomicCounterStore`, and test/feature-gated `MockStatefulSigner`.
- `crates/agile-p2mr-wallet/src/failover_router.rs` — `SuiteHealthPolicy`, `OutputScriptKind`, `TxOutputScript`, `S1DrainRequirement`, `SelectedSpendLeaf`, `SpendPackage`, `FailoverSelector`, `validate_spend_transaction_policy`, and `verify_agile_transaction`.
- `crates/agile-p2mr-wallet/src/lib.rs` — public re-exports for `counter_store` and `failover_router`.
- `crates/agile-p2mr-wallet/tests/sprint1c_failover_and_wal_tests.rs` — WAL durability/rollback/truncation/generation-mismatch -> stateless `0xc4` fallback tests, 4-epoch crisis failover test, `80,000 VCU` ceiling test, and golden vector reproducibility assertion.
- `tests/vectors/sprint1_p2mr_vectors.json` — committed public Sprint 1 v0.3.0 golden reference vectors.

## 3. Verification Commands & Outputs

Executed on Apple M4 Pro (`rustc 1.95.0` / `cargo 1.95.0`):

- `cargo test --workspace`: **PASS** (`14 passed; 0 failed` across `agile-primitives` and `agile-p2mr-wallet`, including `counter_wal_durability_and_rollback_tamper_truncation_stateless_fallback`, `four_epoch_crisis_failover_and_golden_vectors`, and `thousand_repeated_derivations_are_byte_identical`).
- `cargo clippy --workspace --all-targets -- -D warnings` & `cargo clippy --workspace --all-targets --all-features -- -D warnings`: **PASS** (0 warnings, 0 errors).
- `cargo fmt --all -- --check`: **PASS**.

## 4. Key Design Decisions

- **Linear `CounterLease` capability token**: `CounterLease` has private fields and implements neither `Clone` nor `Copy`, so `MockStatefulSigner::sign_with_lease` structurally cannot be called unless `AtomicCounterStore::advance_and_lock` has already completed `File::sync_all()`, `fs::rename`, and parent directory `sync_all()`.
- **Dual record + header HMAC-SHA256 authentication**: Protects both individual counter entries and the record set cardinality/generation header so record deletion, file truncation, `generation_uuid` mismatch, and stale-snapshot restoration all deterministically raise `CounterRollbackDetected` and persist `tainted = true`.
- **Zero secrets in committed golden vectors**: Per `.trellis/spec/backend/database-guidelines.md`, `tests/vectors/sprint1_p2mr_vectors.json` records public Merkle roots, `bc1z...`/`bcrt1z...` Bech32m addresses, leaf scripts, control blocks, `pk_commitment`s, and SHA-256 digests of public keys and spend witnesses without writing mnemonics, master seeds, or secret keys to disk.

## 5. Deviations / Open Questions

- None. Stacked on `feat/s1b-p2mr-hd-tree` (PR #26).

## 6. Review Notes

- Branch: `feat/s1c-counter-wal-failover-router` (stacked on `feat/s1b-p2mr-hd-tree` at `1ba428f`).
- PR targets `feat/s1b-p2mr-hd-tree` until PR #25 and PR #26 merge; do not merge prematurely.

## 7. Next Steps

- Sprint 1 (`agile-primitives` + `agile-p2mr-wallet`) is now feature-complete under Spec v0.3.0.
- Next engineering tracks per `docs/roadmap.md`: C-FFI consensus library (`crates/bitagile-ffi`), plain-BIP-360 wallet profile / conformance vectors, or Bitcoin Inquisition signet integration (Sprint 3′).
