# Implementation Plan: Sprint 1A — `crates/agile-primitives`

## Ordered Implementation Checklist

1. Create root `Cargo.toml` declaring workspace members `["crates/agile-primitives"]` and shared exact dependency versions (`sha2`, `sha3`, `hmac`, `subtle`, `zeroize`, `thiserror`, `rand_core`, `secp256k1`, `ml-dsa`, `slh-dsa`), plus `exclude = ["research", "tools"]`.
2. Implement `crates/agile-primitives/src/error.rs` (`PrimitiveError`) and `src/tagged_hash.rs` (`tagged_hash` + `keygen_seed_stream` returning a SHAKE256 reader for seed slices, per design §1).
3. Implement `crates/agile-primitives/src/suite.rs` (`HardnessAssumption`, `SuiteLifecycleState`, `SecretKeyBytes` with `Zeroizing` and redacted `Debug`, `DerivedKeypair`, `SignContext`, `AgileCryptoSuite`).
4. Implement `src/schnorr_secp.rs` (`0xc0` BIP-340 Schnorr keygen, deterministic auxiliary randomness from `SHAKE256(sk || sighash)`, and constant-time verification).
5. Implement `src/lattice_pqc.rs` (`0xc2` `MlDsa44Suite`: `KeyGen_internal(ξ)` seed-based keygen, deterministic signing, strict length checks, integer-only verification) with FIPS 204 KAT tests.
6. Implement `src/hash_slh.rs` (`0xc4` `SlhDsaSha2_128sSuite`: `slh_keygen_internal` from the 48-byte seed slice, deterministic signing, strict length checks) with FIPS 205 KAT tests.
7. Write comprehensive unit tests covering golden determinism, round-trip verification, 1-bit tamper rejection, trailing-byte malleability rejection, and `<REDACTED>` secret debug formatting.

## Validation Commands

```bash
cargo fmt --all -- --check
cargo clippy -p agile-primitives --all-targets -- -D warnings
cargo test -p agile-primitives -- --nocapture
```

## Risky Files & Rollback Points

- `src/hash_slh.rs`: SLH-DSA-SHA2-128s signing is slow (it can take hundreds of milliseconds), so keep the number of sign calls in tests small and run them in release mode where needed.
- `src/lattice_pqc.rs`: Confirm the exact public API versions of `ml-dsa` and `slh-dsa` on crates.io when running `cargo check`.
