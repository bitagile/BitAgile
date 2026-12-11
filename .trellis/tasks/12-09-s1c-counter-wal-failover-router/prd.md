# PRD: Sprint 1C — Atomic Counter Anti-Rollback WAL & S0/S1/S2 Failover Router

## Goal & User Value

Complete `crates/agile-p2mr-wallet` by delivering the atomic write-ahead monotonic counter store (`counter_store.rs`) for stateful `0xc4` hash signatures and the lifecycle-aware `FailoverSelector` (`failover_router.rs`), proving end-to-end zero-address-change failover across `S0 -> S1 -> S2` cryptographic emergencies and automatic stateless fallback under counter corruption/rollback attacks.

## Background & Dependencies

- **Prerequisite Child Tasks**: Requires `12-09-s1a-agile-primitives` and `12-09-s1b-p2mr-hd-tree` completed.
- Specified in `docs/specs/01-bip-agile-p2mr-and-hd-wallet.md` (§4, §5), `docs/specs/02-lifecycle-circuit-breaker.md` (§2, §4), and `docs/specs/04-mvp-engineering-spec.md` (§3, §4).
- Governed by `.trellis/spec/backend/database-guidelines.md` (atomic temp-file + `sync_all()` + rename before signing, `device_slot_id` isolation, HMAC anti-rollback check, tainting & stateless fallback) and `.trellis/spec/backend/logging-guidelines.md` (structured `tracing` with zero secret leakage).

## Scope decision (user, 2026-12-09)

No real stateful hash suite exists in Sprint 1. SHRIMPS/SHRINCS are deferred, see the s1a PRD. Build the counter WAL generically, keyed by `key_id`, and exercise it with a **test-only `MockStatefulSigner`** behind `#[cfg(any(test, feature = "test-mock-stateful"))]`. The mock consumes a `CounterLease` and fails closed without one. The real `0xc4` leaf is the stateless `SLH-DSA-SHA2-128s` suite, and it is the fallback target whenever the stateful path gets tainted.

## Functional Requirements

1. **Atomic Monotonic Counter Store (`src/counter_store.rs`)**:
   - Persist per-device `device_slot_id in [0, 1023]`, `generation_uuid`, and per-key monotonic counter + `tainted` flag protected by `HMAC-SHA256(storage_auth_key, generation_uuid || key_id || device_slot_id || counter || tainted)`.
   - Enforce write-ahead durability: increment counter, write temp file, `File::sync_all()`, `std::fs::rename`, and sync parent directory **before** returning a `CounterLease` token required by stateful `0xc4` signing.
   - Detect rollback/tampering (MAC mismatch, missing record for previously registered key, or mismatched `generation_uuid`), permanently mark the key `StatefulPathTainted`, and fall back transparently to the stateless `SlhDsaSha2_128sSuite` leaf. In Sprint 1, the tests exercise this through `MockStatefulSigner`.
2. **Lifecycle-Aware Spend Router & `S1` Drain Guard (`src/failover_router.rs`)**:
   - Maintain a `SuiteHealthPolicy` mapping `suite_id -> SuiteLifecycleState` (`ActiveS0`, `IsolatedS1`, `DisabledS2`).
   - `FailoverSelector::select_spend_leaf`:
     - Exclude all leaves in `DisabledS2`.
     - Prefer `ActiveS0` leaves ordered by lowest total virtual bytes (`(witness_bytes + control_block_bytes + 3) / 4`).
     - Fall back to `IsolatedS1` leaves only if no `ActiveS0` leaf exists in the UTXO tree, attaching an `S1DrainRequirement` guard.
   - Enforce `validate_spend_transaction_policy`:
     - Reject any spend of a `DisabledS2` leaf with `AgileWalletError::SuiteDisabled(suite_id)`.
     - When spending an `IsolatedS1` leaf, verify that every non-`OP_RETURN` transaction output is a valid Witness v2 `P2MR` script (`0x52 0x20 <32-byte root>`), returning `Err(AgileWalletError::InvalidS1DrainOutput)` if any output pays legacy `P2PK` / `P2PKH` / `P2WPKH` / `P2TR`.
     - Compute total transaction `VCU` across inputs and reject if exceeding `MAX_BLOCK_VCU` (`80,000 VCU`).
3. **Golden Vector Export & End-to-End Failover Integration Test**:
   - Generate deterministic Sprint 1 reference vectors (`tests/vectors/sprint1_p2mr_vectors.json`) and run a multi-stage crisis test demonstrating spending from the **identical `bcrt1z...` address** across four epochs:
     1. Epoch 1 (All `S0`): automatically picks `0xc0` Schnorr (`96 B` key+sig, `33 B` control block, `10 VCU`).
     2. Epoch 2 (`0xc0` degraded to `S1`, tested on a legacy-style or `0xc0`-forced UTXO): blocks legacy `P2WPKH` change output (`InvalidS1DrainOutput`) and succeeds when draining to a fresh upgraded `P2MR` output.
     3. Epoch 3 (`0xc0` tripped to `S2`): seamlessly switches to depth-2 `0xc2` `ML-DSA-44` (`65 B` control block, `15 VCU`) with zero address change.
     4. Epoch 4 (`0xc2` also tripped to `S2`): switches to depth-2 `0xc4` `SLH-DSA-SHA2-128s` (`65 B` control block, provisional `60 VCU`). A separate test covers the stateful path: the `MockStatefulSigner` has its counter file corrupted or rolled back, raises `CounterRollbackDetected`, taints the key, and the router completes the same spend through the `0xc4` SLH-DSA leaf.

## Acceptance Criteria

1. Simulated counter tamper, truncation, or stale-snapshot rollback reliably raises `CounterRollbackDetected` internally, marks the key tainted, and produces a valid `P2MR` spend witness via stateless `0xc4` fallback with zero fund loss.
2. All four epochs of the crisis integration test pass against the exact same initial `P2MR` Merkle root (`bcrt1z...`).
3. `tests/vectors/sprint1_p2mr_vectors.json` is generated and verified reproducibly in `cargo test --workspace`.
4. `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass with zero warnings.

## Out of Scope

- Any `0xc6` / STARK work (removed from v1 by ADR 0001) and C++ Bitcoin Core `interpreter.cpp` FFI wiring (Sprint 3).
