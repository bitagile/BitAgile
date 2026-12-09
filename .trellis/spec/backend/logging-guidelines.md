# Logging Guidelines

> Zero-secret telemetry, consensus verifier silence, and structured `tracing` conventions.

---

## Overview

In cryptographic wallet and consensus verification software, careless logging is a critical vulnerability class. BitAgile enforces strict separation between **silent pure verifiers** and **redacted structured wallet diagnostics**.

---

## Architectural Logging Rules

1. **Zero Logging Inside Consensus & FFI Verifiers**:
   - `crates/agile-primitives`, `crates/stark-crypto-vm::verifier_kernel`, and `crates/bitagile-ffi` must **never** initialize global loggers or emit stdout/stderr/log lines during verification. Consensus verification must be a pure, side-effect-free function returning `Result<VerifyOutcome, Error>`.
2. **Structured `tracing` in Wallet, Router & Prover Crates**:
   - `crates/agile-p2mr-wallet` and benchmark/simulation binaries use the `tracing` crate (`tracing::info!`, `tracing::warn!`, `tracing::debug!`) with structured key-value fields. Do not call `println!` or `eprintln!` inside library crates.

---

## Log Levels (Wallet & Router Only)

- `error!`: Critical storage or security guard failures (`CounterRollbackDetected`, `CounterPersistenceFailure`, `NoViableSpendLeaf`).
- `warn!`: Degraded cryptographic posture events (e.g., suite transitioned to `IsolatedS1` or `DisabledS2`, automatic failover triggered to secondary lattice/hash leaf, or stateful counter tainted and falling back to stateless `SLH-DSA`).
- `info!`: High-level lifecycle transitions (suite health manifest updated, CISA-PQ batch proof completed with input count and compressed byte ratio).
- `debug!`: Candidate leaf cost scoring (`suite_id`, `leaf_depth`, `estimated_vbytes`, `vcu_cost`).

---

## What NOT to Log (Strict Secret Redaction)

**NEVER** log or implement default unredacted `fmt::Debug` / `fmt::Display` on types holding:
- BIP-39 mnemonics, passphrases, or 64-byte master seeds.
- Extended private keys, `HMAC-SHA512` chain codes, or `SHAKE256` DRBG entropy streams.
- Raw secret key bytes (`sk`) for `secp256k1`, `FN-DSA`, `ML-DSA`, or `SHRIMPS` seeds.
- Private witness traces inside `Seed-Lifting` ZK-STARK rescue provers.
- `counter_store` authentication MAC keys.

For structs containing secret material, implement a custom `fmt::Debug` that outputs `"<REDACTED>"` for secret fields:

```rust
impl core::fmt::Debug for DerivedKeyMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DerivedKeyMaterial")
            .field("suite_id", &format_args!("{:#04x}", self.suite_id))
            .field("public_key_len", &self.public_key.len())
            .field("secret_key", &"<REDACTED>")
            .finish()
    }
}
```
