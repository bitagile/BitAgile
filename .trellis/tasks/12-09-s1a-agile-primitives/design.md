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
    ├── lattice_pqc.rs    # 0xc2 FN-DSA-512 & ML-DSA-44 adapters
    └── hash_shrimps.rs   # 0xc4 SHRIMPS multi-device WOTS+-SHA256 + SLH-DSA-SHA2-128s stateless fallback
```

## Cryptographic Contracts & Wire Formats

1. **Deterministic DRBG Stream (`Shake256Rng`)**:
   - Implements `rand_core::{RngCore, CryptoRng}` deterministically over `sha3::Shake256` absorbed with `b"BitAgile-KeyGen-v1" || [suite_id, alg_tag] || leaf_entropy_32`.
   - Enables passing a standard `CryptoRng` directly into pure-Rust PQC keygen routines without touching OS randomness.
2. **Canonical Non-Malleable `FN-DSA-512` Signature Padding**:
   - Standard Falcon-512 compressed signatures vary slightly around ~650–666 bytes; enforce fixed or canonically length-checked encoding (`FN_DSA_512_SIG_SIZE = 666` bytes per `fn-dsa` padded format, rejecting non-zero padding tail mutations).
3. **`SHRIMPS` Composite Key & Dual-Mode Signature (`0xc4`, `alg_tag = 0x11`)**:
   - Public key (`48 B`): `network_seed_prefix (16 B) || merkle_commitment (32 B)`, where `merkle_commitment = TaggedHash("BitAgile/SHRIMPS-Root", stateful_devices_root_32 || slh_dsa_pk_32)`.
   - Stateful mode signature (`mode = 0x00`): `0x00 || device_slot_id (u16 LE) || leaf_idx (u16 LE) || wots_chains || auth_path` (compact SHA-256 hash-based signature for `N_dev = 1024`, `K_leaves_per_dev = 16` everyday spends per UTXO).
   - Stateless fallback signature (`mode = 0x01`): `0x01 || stateful_devices_root_32 (32 B) || slh_dsa_pk_32 (32 B) || slh_dsa_sha2_128s_sig (7,856 B)` (`7,921 B` total), verified strictly via SHA-256 Merkle binding + FIPS 205 `SLH-DSA-SHA2-128s`.
4. **Secret Hygiene**:
   - `SecretKeyBytes(Zeroizing<Vec<u8>>)` implements `ZeroizeOnDrop` and custom `fmt::Debug` printing `"SecretKeyBytes(<REDACTED>)"`.

## Safety & Determinism Invariants

- Enforce `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used)]` across non-test code in `crates/agile-primitives`.
- Verification routines perform zero floating-point operations (`fn-dsa` verification uses integer NTT mod `q = 12289`; `ml-dsa` uses integer NTT mod `q = 8380417`; `SHRIMPS` / `SLH-DSA` use pure SHA-256).
