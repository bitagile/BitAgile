# PRD: Sprint 1A — Cargo Workspace & Orthogonal AgileCryptoSuite Primitives

## Goal & User Value

Initialize the BitAgile Cargo workspace and deliver `crates/agile-primitives`. It provides a unified, deterministic Rust interface (`AgileCryptoSuite`), with no floating point in verification, that wraps three signature families resting on independent (orthogonal) hardness assumptions:
1. `0xc0` classical elliptic curve: `secp256k1` BIP-340 Schnorr
2. `0xc2` structured lattice PQC: `ML-DSA-44` (FIPS 204)
3. `0xc4` symmetric-hash-only PQC: `SLH-DSA-SHA2-128s` (FIPS 205, stateless)

## Scope decision (user, 2026-12-09): narrow Sprint 1

Sprint 1 builds only FIPS-final or BIP-final algorithms: `0xc0` Schnorr, `0xc2` ML-DSA-44, and `0xc4` SLH-DSA-SHA2-128s. **FN-DSA-512** (FIPS 206 is still a draft) and **SHRIMPS/SHRINCS** (Blockstream's BIP is still a draft) are **deferred** to a follow-up task, opened once their specs are final. Do not implement a home-made stateful hash scheme. The `alg_tag` registry values for the deferred suites stay reserved, as in Spec 01 §2.

## Background & Confirmed Facts

- Specified in `docs/specs/01-bip-agile-p2mr-and-hd-wallet.md` (§2, §3.2) and `docs/specs/04-mvp-engineering-spec.md` (§2, §3.1).
- No prerequisite child tasks exist; this is the first deliverable in Sprint 1 (`12-09-sprint1-primitives-p2mr-wallet`).
- Must obey `.trellis/spec/backend/quality-guidelines.md` (zero `f32`/`f64` in verification paths, `ZeroizeOnDrop` + redacted `Debug` for secret keys, deterministic `SHAKE256` keygen without `OsRng`, zero `.unwrap()`/`.expect()` in verifier paths).

## Functional Requirements

1. **Workspace & Crate Initialization**:
   - Create the root `Cargo.toml` with `exclude = ["research", "tools"]`, so the standalone Phase 1 spike projects and `tools/exposure-scanner` are not captured (`resolver = "2"`, shared workspace dependencies: `sha2`, `sha3`, `hmac`, `subtle`, `zeroize`, `thiserror`, `hex`, `secp256k1`, plus pure-Rust PQC crates for `ML-DSA-44` and `SLH-DSA-SHA2-128s`).
   - Create `crates/agile-primitives` exposing `suite`, `error`, `tagged_hash`, `schnorr_secp`, `lattice_pqc`, and `hash_slh`.
2. **Core Domain Types & Trait (`src/suite.rs`)**:
   - `HardnessAssumption`: `EllipticCurveDlp`, `StructuredLattice`, `SymmetricHashOnly` (no `StarkVirtualized`: `0xc6` is out of v1 scope per ADR 0001).
   - `SuiteLifecycleState`: `ActiveS0`, `IsolatedS1`, `DisabledS2`.
   - `SignContext`: encapsulates `sighash: [u8; 32]` and an optional `stateful: Option<StatefulParams>` slot (`device_slot_id: u16`, `monotonic_counter: u32`). It is reserved for the deferred stateful suites and is `None` for every Sprint 1 suite.
   - `AgileCryptoSuite` trait exposing: `suite_id() -> u8`, `alg_tag() -> u8`, `assumption() -> HardnessAssumption`, `vcu_cost() -> u32`, `derive_keypair_from_entropy(leaf_entropy: &[u8; 32]) -> Result<DerivedKeypair, PrimitiveError>`, `pk_commitment(pk: &[u8]) -> Result<[u8; 32], PrimitiveError>`, `sign(sk: &SecretKeyBytes, ctx: &SignContext) -> Result<Vec<u8>, PrimitiveError>`, `verify(pk: &[u8], sighash: &[u8; 32], sig: &[u8]) -> Result<(), PrimitiveError>`, and `estimated_witness_bytes() -> usize`.
3. **Domain-Separated Deterministic Keygen & Tagged Hashes**:
   - Implement BIP-340-style `tagged_hash(tag: &[u8], payload: &[u8]) -> [u8; 32]` (`SHA256(SHA256(tag) || SHA256(tag) || payload)`).
   - Implement Spec 01 §3.2 (v0.2.0) exactly.
     - `stream = SHAKE256("BitAgile-KeyGen-v1" || suite_id || alg_tag || leaf_entropy_32)` produces **seeds only**, and each seed goes to the algorithm's standardized seed-based keygen:
       - ML-DSA: `KeyGen_internal(ξ = stream[0..32])`
       - SLH-DSA-SHA2-128s: `SK.seed = stream[0..16]`, `SK.prf = stream[16..32]`, `PK.seed = stream[32..48]`
     - Schnorr does **not** use the stream. Its BIP-340 secret key is `leaf_entropy_32` itself.
     - **Do not** pass a SHAKE-backed `CryptoRng` into ML-DSA or SLH-DSA keygen. Use their seed-based entry points.
   - Identical entropy must yield byte-identical keypairs across runs and architectures.
   - Add known-answer tests against the official FIPS 204/205 KAT vectors, so that seed handling demonstrably matches the standard.
4. **Orthogonal Suite Implementations**:
   - `SchnorrSecp256k1Suite` (`suite_id = 0xc0`, `alg_tag = 0x00`, `10 VCU`, `32 B` x-only pk, `64 B` BIP-340 deterministic signature).
   - `MlDsa44Suite` (`suite_id = 0xc2`, `alg_tag = 0x03`, `15 VCU`, `1,312 B` pk, `2,420 B` signature, deterministic signing).
   - `SlhDsaSha2_128sSuite` (`suite_id = 0xc4`, `alg_tag = 0x12`, provisional `60 VCU` `[UNMEASURED — Phase 1]` per Spec 02 §4 note, `32 B` pk, `7,856 B` signature, deterministic signing variant).

## Acceptance Criteria

1. `cargo build --workspace`, `cargo fmt --all -- --check`, and `cargo clippy --workspace --all-targets -- -D warnings` succeed cleanly.
2. For each of the 4 implemented concrete suites (`SchnorrSecp256k1Suite`, `MlDsa44Suite`, `SlhDsaSha2_128sSuite`):
   - Determinism test: calling `derive_keypair_from_entropy` twice with the same `[u8; 32]` produces identical `(pk, sk)`.
   - Round-trip test: `sign` followed by `verify` returns `Ok(())`.
   - Bit-flip & malleability test: flipping any bit in `pk`, `sighash`, or `sig`, or appending a trailing `0x00` byte to `sig`, returns `Err(PrimitiveError::VerificationFailed)` or `Err(PrimitiveError::MalformedSignature)`.
3. Formatting `DerivedKeypair` or `SecretKeyBytes` with `{:?}` outputs `"<REDACTED>"` without leaking any secret key byte.

## Out of Scope

- BIP-39 mnemonic parsing, `HMAC-SHA512` path traversal, and `P2MR` Merkle tree encoding (owned by `12-09-s1b-p2mr-hd-tree`).
- Disk persistence of stateful hash counters and `FailoverSelector` policy routing (owned by `12-09-s1c-counter-wal-failover-router`).
