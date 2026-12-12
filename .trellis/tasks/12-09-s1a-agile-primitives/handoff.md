# Handoff: Sprint 1A — Cargo Workspace & Orthogonal `agile-primitives`

## 1. Summary

Initialized the root BitAgile Cargo workspace (`Cargo.toml` + `Cargo.lock`, `resolver = "2"`, `exclude = ["research", "tools"]`) and implemented `crates/agile-primitives` covering the narrow Sprint 1 scope (FIPS-final / BIP-final algorithms only, with `0xc6` excluded per ADR 0001):

- `0xc0` `SchnorrSecp256k1Suite` (`alg_tag = 0x00`, `10 VCU`, `32 B` x-only pk, `64 B` deterministic BIP-340 signature; uses `leaf_entropy_32` directly without SHAKE256 expansion).
- `0xc2` `MlDsa44Suite` (`alg_tag = 0x03`, `15 VCU`, `1,312 B` pk, `2,420 B` deterministic FIPS 204 signature; `ML-DSA.KeyGen_internal(ξ = stream[0..32])`).
- `0xc4` `SlhDsaSha2_128sSuite` (`alg_tag = 0x12`, provisional `60 VCU`, `32 B` pk, `7,856 B` deterministic FIPS 205 signature; `slh_keygen_internal(stream[0..16], stream[16..32], stream[32..48])`).

## 2. Deliverables & Paths

- `Cargo.toml` — root Cargo workspace (`resolver = "2"`, `members = ["crates/agile-primitives"]`, `exclude = ["research", "tools"]`).
- `Cargo.lock` — pinned workspace lockfile.
- `crates/agile-primitives/Cargo.toml` — crate manifest.
- `crates/agile-primitives/src/lib.rs` — crate root with `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]`.
- `crates/agile-primitives/src/error.rs` — `PrimitiveError` typed error enum (`thiserror`).
- `crates/agile-primitives/src/tagged_hash.rs` — BIP-340 `tagged_hash`, `tagged_hash_parts`, `compute_pk_commitment`, and Spec 01 §3.2 `derive_keygen_seed` (`SHAKE256("BitAgile-KeyGen-v1" || suite_id || alg_tag || leaf_entropy_32)`).
- `crates/agile-primitives/src/suite.rs` — `HardnessAssumption` (3 v1 variants), `SuiteLifecycleState`, `StatefulParams`, `SignContext`, `SecretKeyBytes` (`Zeroizing` + `"<REDACTED>"` `Debug`), `DerivedKeypair` (`"<REDACTED>"` `Debug`), and `AgileCryptoSuite` trait.
- `crates/agile-primitives/src/schnorr_secp.rs` — `SchnorrSecp256k1Suite`.
- `crates/agile-primitives/src/lattice_pqc.rs` — `MlDsa44Suite`.
- `crates/agile-primitives/src/hash_slh.rs` — `SlhDsaSha2_128sSuite`.
- `crates/agile-primitives/tests/suites.rs` — conformance, determinism, redaction, domain-separation, bit-flip/malleability, and official NIST ACVP FIPS 204 & FIPS 205 keygen KAT tests.

## 3. Verification Commands & Outputs

All commands executed on Apple M4 Pro (macOS, `rustc 1.95.0` / `cargo 1.95.0`):

- `cargo test --workspace`: **PASS** (`6 passed; 0 failed` in `tests/suites.rs`, including `fips204_mldsa44_acvp_keygen_kat` and `fips205_slh_dsa_sha2_128s_acvp_keygen_kat`).
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS** (0 warnings, 0 errors).
- `cargo fmt --all -- --check`: **PASS**.

## 4. Key Design Decisions

- **Pure-Rust FIPS crates with seed-based entry points**: Selected `fips204 = "0.4"` (`ml-dsa-44`) and `fips205 = "0.4"` (`slh_dsa_sha2_128s`, `default-rng`) because both expose direct FIPS-internal seed keygen (`ml_dsa_44::KG::keygen_from_seed` and `slh_dsa_sha2_128s::KG::keygen_with_seeds`) and deterministic signing (`try_sign_with_seed(&[0u8; 32], ...)` for FIPS 204; `try_sign(..., false)` with `hedged = false` for FIPS 205) without wrapping a SHAKE stream in a custom `CryptoRng`.
- **Compile-time safety enforcement**: `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]` at crate root enforce zero `unsafe` and zero floating-point arithmetic across all verification and codec paths.
- **Secret redaction & zeroization**: `SecretKeyBytes` wraps `zeroize::Zeroizing<Vec<u8>>`; both `SecretKeyBytes` and `DerivedKeypair` implement `Debug` to emit `"<REDACTED>"` with zero secret-byte leakage.

## 5. Deviations / Open Questions

- None. `FN-DSA-512` (FIPS 206 draft) and `SHRIMPS`/`SHRINCS` (draft BIP) remain deferred per the narrow Sprint 1 scope decision, with `StatefulParams` reserved in `SignContext`.
- `SlhDsaSha2_128sSuite::VCU_COST = 60` is provisional per Spec 02 §4 until benchmarked on the reference machine.

## 6. Review Notes

- Branch: `feat/s1a-agile-primitives` (branched from `main` at `7d97597`).
- Not merged; ready for review.

## 7. Next Steps

- Downstream Sprint 1b (`12-09-s1b-p2mr-hd-tree`) can immediately depend on `agile-primitives` to build `crates/agile-p2mr-wallet`.
