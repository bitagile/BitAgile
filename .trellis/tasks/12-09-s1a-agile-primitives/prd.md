# PRD: Sprint 1A — Cargo Workspace & Orthogonal AgileCryptoSuite Primitives

## Goal & User Value

Initialize the BitAgile Cargo workspace and deliver `crates/agile-primitives`, providing a unified, deterministic, zero-float-verifier Rust interface (`AgileCryptoSuite`) wrapping three mathematically orthogonal signature families:
1. `0xc0` Classical Elliptic Curve (`secp256k1` BIP-340 Schnorr)
2. `0xc2` Structured Lattice PQC (`FN-DSA-512` and `ML-DSA-44`)
3. `0xc4` Pure Symmetric-Hash PQC (`SHRIMPS` multi-device stateful compact hash signature + `SLH-DSA-SHA2-128s` stateless fallback)

## Background & Confirmed Facts

- Specified in `docs/specs/01-bip-agile-p2mr-and-hd-wallet.md` (§2, §3.2) and `docs/specs/04-mvp-engineering-spec.md` (§2, §3.1).
- No prerequisite child tasks exist; this is the first deliverable in Sprint 1 (`12-09-sprint1-primitives-p2mr-wallet`).
- Must obey `.trellis/spec/backend/quality-guidelines.md` (zero `f32`/`f64` in verification paths, `ZeroizeOnDrop` + redacted `Debug` for secret keys, deterministic `SHAKE256` keygen without `OsRng`, zero `.unwrap()`/`.expect()` in verifier paths).

## Functional Requirements

1. **Workspace & Crate Initialization**:
   - Create root `Cargo.toml` (`resolver = "2"`, shared workspace dependencies: `sha2`, `sha3`, `hmac`, `subtle`, `zeroize`, `thiserror`, `hex`, `secp256k1`, plus pure-Rust PQC crates for `FN-DSA-512`, `ML-DSA-44`, and `SLH-DSA-SHA2-128s`).
   - Create `crates/agile-primitives` exposing `suite`, `error`, `tagged_hash`, `schnorr_secp`, `lattice_pqc`, and `hash_shrimps`.
2. **Core Domain Types & Trait (`src/suite.rs`)**:
   - `HardnessAssumption`: `EllipticCurveDlp`, `StructuredLattice`, `SymmetricHashOnly`, `StarkVirtualized`.
   - `SuiteLifecycleState`: `ActiveS0`, `IsolatedS1`, `DisabledS2`.
   - `SignContext`: encapsulates `sighash: [u8; 32]` and optional stateful hash parameters `(device_slot_id: u16, monotonic_counter: u32)` or explicit `ForceStatelessFallback`.
   - `AgileCryptoSuite` trait exposing: `suite_id() -> u8`, `alg_tag() -> u8`, `assumption() -> HardnessAssumption`, `vcu_cost() -> u32`, `derive_keypair_from_entropy(leaf_entropy: &[u8; 32]) -> Result<DerivedKeypair, PrimitiveError>`, `pk_commitment(pk: &[u8]) -> Result<[u8; 32], PrimitiveError>`, `sign(sk: &SecretKeyBytes, ctx: &SignContext) -> Result<Vec<u8>, PrimitiveError>`, `verify(pk: &[u8], sighash: &[u8; 32], sig: &[u8]) -> Result<(), PrimitiveError>`, and `estimated_witness_bytes() -> usize`.
3. **Domain-Separated Deterministic Keygen & Tagged Hashes**:
   - Implement BIP-340-style `tagged_hash(tag: &[u8], payload: &[u8]) -> [u8; 32]` (`SHA256(SHA256(tag) || SHA256(tag) || payload)`).
   - Expand `leaf_entropy` through `SHAKE256("BitAgile-KeyGen-v1" || suite_id || alg_tag || leaf_entropy)` so identical entropy yields byte-identical keypairs across runs and architectures.
4. **Orthogonal Suite Implementations**:
   - `SchnorrSecp256k1Suite` (`suite_id = 0xc0`, `alg_tag = 0x00`, `10 VCU`, `32 B` x-only pk, `64 B` BIP-340 deterministic signature).
   - `FnDsa512Suite` (`suite_id = 0xc2`, `alg_tag = 0x01`, `10 VCU`, `897 B` pk, `666 B` padded/canonical signature) and `MlDsa44Suite` (`suite_id = 0xc2`, `alg_tag = 0x03`, `15 VCU`, `1,312 B` pk, `2,420 B` signature).
   - `ShrimpsHybridHashSuite` (`suite_id = 0xc4`, `alg_tag = 0x11`, `40 VCU`): commits both a multi-device WOTS+/XMSS stateful root (`N_dev = 1024` device slots) and an `SLH-DSA-SHA2-128s` stateless public key into a compact 48-byte composite public key; verifies either a compact stateful signature header (`mode = 0x00`) or a stateless `SLH-DSA-SHA2-128s` fallback signature (`mode = 0x01`, `7,856 B` payload).

## Acceptance Criteria

1. `cargo build --workspace`, `cargo fmt --all -- --check`, and `cargo clippy --workspace --all-targets -- -D warnings` succeed cleanly.
2. For each of the 4 implemented concrete suites (`SchnorrSecp256k1Suite`, `FnDsa512Suite`, `MlDsa44Suite`, `ShrimpsHybridHashSuite` in both stateful and stateless modes):
   - Determinism test: calling `derive_keypair_from_entropy` twice with the same `[u8; 32]` produces identical `(pk, sk)`.
   - Round-trip test: `sign` followed by `verify` returns `Ok(())`.
   - Bit-flip & malleability test: flipping any bit in `pk`, `sighash`, or `sig`, or appending a trailing `0x00` byte to `sig`, returns `Err(PrimitiveError::VerificationFailed)` or `Err(PrimitiveError::MalformedSignature)`.
3. Formatting `DerivedKeypair` or `SecretKeyBytes` with `{:?}` outputs `"<REDACTED>"` without leaking any secret key byte.

## Out of Scope

- BIP-39 mnemonic parsing, `HMAC-SHA512` path traversal, and `P2MR` Merkle tree encoding (owned by `12-09-s1b-p2mr-hd-tree`).
- Disk persistence of stateful hash counters and `FailoverSelector` policy routing (owned by `12-09-s1c-counter-wal-failover-router`).
