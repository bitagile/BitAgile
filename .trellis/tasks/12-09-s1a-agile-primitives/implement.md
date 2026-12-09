# Implementation Plan: Sprint 1A — `crates/agile-primitives`

## Ordered Implementation Checklist

1. Create root `Cargo.toml` declaring workspace members `["crates/agile-primitives"]` and shared exact dependency versions (`sha2`, `sha3`, `hmac`, `subtle`, `zeroize`, `thiserror`, `rand_core`, `secp256k1`, `fn-dsa`, `ml-dsa`, `slh-dsa`).
2. Implement `crates/agile-primitives/src/error.rs` (`PrimitiveError`) and `src/tagged_hash.rs` (`tagged_hash` + `Shake256Drbg` implementing `RngCore` + `CryptoRng`).
3. Implement `crates/agile-primitives/src/suite.rs` (`HardnessAssumption`, `SuiteLifecycleState`, `SecretKeyBytes` with `Zeroizing` and redacted `Debug`, `DerivedKeypair`, `SignContext`, `AgileCryptoSuite`).
4. Implement `src/schnorr_secp.rs` (`0xc0` BIP-340 Schnorr keygen, deterministic auxiliary randomness from `SHAKE256(sk || sighash)`, and constant-time verification).
5. Implement `src/lattice_pqc.rs` (`0xc2` `FnDsa512Suite` and `MlDsa44Suite` deterministic keygen, deterministic signing, strict canonical length checking, and pure-integer NTT verification).
6. Implement `src/hash_shrimps.rs` (`0xc4` `ShrimpsHybridHashSuite` dual-tree composite public key commitment, compact stateful WOTS+/Merkle signing/verification across `1024` device slots, and `SLH-DSA-SHA2-128s` stateless fallback signing/verification).
7. Write comprehensive unit tests covering golden determinism, round-trip verification, 1-bit tamper rejection, trailing-byte malleability rejection, and `<REDACTED>` secret debug formatting.

## Validation Commands

```bash
cargo fmt --all -- --check
cargo clippy -p agile-primitives --all-targets -- -D warnings
cargo test -p agile-primitives -- --nocapture
```

## Risky Files & Rollback Points

- `src/hash_shrimps.rs`: Key generation for 1,024 device slots must derive the chosen slot lazily or bound per-slot tree height (e.g., `K = 4..8` leaves per slot or lazy subtree evaluation) so `derive_keypair_from_entropy` completes in `< 50 ms` rather than hashing millions of unused leaves up front.
- `src/lattice_pqc.rs`: Confirm exact public API versions of `fn-dsa`, `ml-dsa`, and `slh-dsa` on crates.io when running `cargo check`.
