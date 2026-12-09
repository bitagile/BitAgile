# Technical Design: Sprint 1A — `crates/agile-primitives`

## Module Architecture

```text
crates/agile-primitives/
├── Cargo.toml
└── src/
    ├── lib.rs            # Public exports; #![forbid(unsafe_code)]
    ├── error.rs          # PrimitiveError (thiserror)
    ├── tagged_hash.rs    # SHA-256 tagged hash & SHAKE256 deterministic DRBG reader
    ├── suite.rs          # AgileCryptoSuite, HardnessAssumption, SuiteLifecycleState, SecretKeyBytes
    ├── schnorr_secp.rs   # 0xc0 BIP-340 Schnorr over secp256k1
    ├── lattice_pqc.rs    # 0xc2 ML-DSA-44 adapter
    └── hash_slh.rs       # 0xc4 SLH-DSA-SHA2-128s adapter (stateless)
```

## Cryptographic Contracts & Wire Formats

1. **Deterministic seed stream (`keygen_seed_stream`)**, following Spec 01 §3.2 (v0.2.0):
   - `fn keygen_seed_stream(suite_id: u8, alg_tag: u8, leaf_entropy: &[u8; 32]) -> Shake256Reader` absorbs `b"BitAgile-KeyGen-v1" || [suite_id, alg_tag] || leaf_entropy_32`.
   - Callers read fixed seed slices from the stream (ML-DSA ξ = 32 B; SLH-DSA SK.seed‖SK.prf‖PK.seed = 48 B) and call the crates' **seed-based** keygen.
   - It is **not** a general `CryptoRng` for standardized algorithms.
   - Schnorr ignores the stream and uses `leaf_entropy_32` as its secret key.
2. **Canonical encodings**: ML-DSA-44 signatures are exactly 2,420 B and SLH-DSA-SHA2-128s signatures exactly 7,856 B. Reject any other length, including a trailing `0x00`, before verification.
3. **Deferred suites**: FN-DSA-512 and SHRIMPS/SHRINCS are out of scope (see PRD scope decision). Keep their `alg_tag` values reserved, and add no code paths for them.
4. **Secret Hygiene**:
   - `SecretKeyBytes(Zeroizing<Vec<u8>>)` implements `ZeroizeOnDrop` and custom `fmt::Debug` printing `"SecretKeyBytes(<REDACTED>)"`.

## Safety & Determinism Invariants

- Enforce `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used)]` across non-test code in `crates/agile-primitives`.
- Verification routines perform zero floating-point operations (`ml-dsa` uses integer NTT mod `q = 8380417`; `slh-dsa` uses pure SHA-256).
