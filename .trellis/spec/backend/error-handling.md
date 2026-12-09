# Error Handling

> Typed error domains, deterministic consensus failure codes, and panic-free C-FFI boundary conventions.

---

## Overview

BitAgile uses `thiserror` for structured, zero-allocation-overhead domain errors across all library crates, and strictly translates all errors into deterministic integer status codes at the `bitagile-ffi` C ABI boundary.

---

## Error Types & Domain Separation

Define explicit `#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]` enums per crate rather than `anyhow::Error` or stringly-typed `Result<T, String>`:

- `agile_primitives::PrimitiveError`: Invalid key length, malformed signature encoding, DRBG stream exhaustion, cryptographic verification failure.
- `agile_p2mr_wallet::AgileWalletError`:
  - `SuiteDisabled(u8)` — attempted spend on an `S2` circuit-broken suite.
  - `InvalidS1DrainOutput` — transaction spending an `S1` isolated input contains a non-`P2MR` or un-upgraded output.
  - `InsufficientOrthogonality` — `P2mrTreeBuilder` given leaves spanning fewer than 2 distinct `HardnessAssumption` categories.
  - `CounterRollbackDetected` / `CounterPersistenceFailure` — stateful hash counter guard tripped.
  - `NoViableSpendLeaf` — all leaves in the tree are disabled and no rescue path is configured.
- `stark_crypto_vm::StarkVmError`: Proof exceeds `MAX_STARK_PROOF_BYTES` (65,536 B), non-canonical field element (`>= p`), trailing garbage bytes (malleability violation), FRI commitment mismatch, unsupported `BA-STARK-v1` profile header.

Reserve `anyhow` strictly for standalone CLI binaries or benchmark harnesses, never inside `crates/agile-*`, `crates/stark-crypto-vm`, or `crates/bitagile-ffi`.

---

## Consensus & Verifier Error Rules

1. **Zero Panics in Verifier & Codec Paths**:
   - `.unwrap()`, `.expect()`, direct slice indexing `buf[i..j]` without bounds checking, and integer overflow panics are **strictly forbidden** in all verification, deserialization, and Merkle tree reconstruction functions. Use `.get(i..j).ok_or(...)?` and checked arithmetic (`checked_add`, `checked_mul`).
2. **Deterministic Error Precedence**:
   - Validate structural bounds in fixed order before invoking expensive cryptography:
     1. Check lifecycle circuit-breaker state (`S2` disabled rejection, `S1` output drain rule).
     2. Check witness stack element counts, control-block size (`1 + 32 * m`, `m <= 128`), and proof byte ceilings (`<= 65,536 B`).
     3. Reconstruct and verify `P2MR` Merkle inclusion in constant time.
     4. Verify `VCU` (Verification Cost Unit) budget availability.
     5. Execute signature or `BA-STARK-v1` proof verification.

---

## C-FFI Boundary Safety (`crates/bitagile-ffi`)

Unwinding a Rust panic across `extern "C"` into C++ (`interpreter.cpp`) is immediate Undefined Behavior. Every exported FFI function must follow this exact pattern:

```rust
pub const BITAGILE_OK: i32 = 0;
pub const BITAGILE_ERR_INVALID_ARG: i32 = -1;
pub const BITAGILE_ERR_SUITE_DISABLED: i32 = -2;
pub const BITAGILE_ERR_S1_DRAIN_VIOLATION: i32 = -3;
pub const BITAGILE_ERR_BUDGET_EXCEEDED: i32 = -4;
pub const BITAGILE_ERR_VERIFY_FAILED: i32 = -5;
pub const BITAGILE_ERR_INTERNAL_PANIC: i32 = -99;

#[no_mangle]
pub extern "C" fn bitagile_verify_p2mr_witness(
    merkle_root_ptr: *const u8,
    witness_ptr: *const u8,
    witness_len: usize,
    suite_state_flags: u32,
    vcu_consumed_out: *mut u32,
) -> i32 {
    let res = std::panic::catch_unwind(|| {
        if merkle_root_ptr.is_null() || witness_ptr.is_null() || vcu_consumed_out.is_null() {
            return BITAGILE_ERR_INVALID_ARG;
        }
        if witness_len > MAX_WITNESS_STACK_BYTES {
            return BITAGILE_ERR_INVALID_ARG;
        }
        // Safe slice construction only after null + ceiling validation
        // ...
        BITAGILE_OK
    });
    res.unwrap_or(BITAGILE_ERR_INTERNAL_PANIC)
}
```
