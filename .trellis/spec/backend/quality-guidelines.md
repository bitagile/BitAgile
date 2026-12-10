# Quality Guidelines

> Consensus determinism, cryptographic hygiene, DoS resource bounds, and verification standards.

---

## Overview

BitAgile operates at the intersection of post-quantum cryptography and Bitcoin consensus validation (STARK proof verification is research only; Spec 03, ADR 0001). Every PR and task iteration must satisfy deterministic execution, constant-time secret handling, and strict memory/CPU bounds.

---

## Forbidden Patterns

1. **Floating-Point Arithmetic in Any Verifier Path (`f32` / `f64`)**:
   - Hardware differences in IEEE-754 rounding or FMA handling across `x86_64` and `aarch64` can split consensus. All on-chain/FFI verifiers (`FN-DSA` NTT verification, `ML-DSA` verification, `SLH-DSA` verification) must use **100% explicit fixed-width unsigned integer arithmetic (`u32`, `u64`, `u128`)**. (Note: `FN-DSA` *signing* on the wallet side may use deterministic emulated floating-point per Thomas Pornin's `fn-dsa` specification, never hardware-dependent non-deterministic floats.)
2. **Untrusted Pre-Allocation (`Vec::with_capacity(untrusted_len)`)**:
   - Never allocate buffers sized from untrusted wire/proof headers before checking protocol ceilings (`MAX_MERKLE_DEPTH = 128`, witness element and stack size limits).
3. **Non-Constant-Time Comparisons on Hashes, Commitments, or Keys**:
   - Never use `==` on slices representing public-key hashes, Merkle roots, or MAC tags when secret material or side-channel-sensitive branches are involved; use `subtle::ConstantTimeEq` (`bool::from(a.ct_eq(&b))`).
4. **System Non-Deterministic RNG Inside `derive_keypair`**:
   - `AgileCryptoSuite::derive_keypair` must be a pure deterministic function of `(master_seed, path)` expanded via domain-separated `SHAKE256("BitAgile-KeyGen-v1" || suite_id || alg_tag || leaf_entropy)`. Never invoke `OsRng` or `thread_rng()` during HD key derivation.
5. **Single-Assumption `P2MR` Trees in Production Builders**:
   - `P2mrTreeBuilder::build()` must enforce `distinct_hardness_assumptions.len() >= 2`. Only test-only helpers explicitly named `build_single_leaf_unchecked_for_test` may bypass this invariant.

---

## Required Patterns

- **Secret Zeroization**: Wrap master seeds, secret keys, and DRBG intermediate buffers in `zeroize::Zeroizing` or `#[derive(Zeroize, ZeroizeOnDrop)]`.
- **Non-Malleable Canonical Encodings**: Reject non-canonical field elements (`val >= PRIME`), oversized compact-size varints, or trailing unused bytes in witness/proof payloads so third parties cannot mutate `wtxid`.
- **Reproducible Builds and Recorded Verifying Keys**: Build `libbitagile_verify.a` reproducibly from a pinned commit, lockfiles, and container image. Build every research zkVM guest (`research/`) with a containerized reproducible build (RISC Zero: `RISC0_USE_DOCKER=1` or `embed_methods_with_options` with `DockerOptions`), commit all `Cargo.lock` files (never gitignore them), and pin toolchains. Record the artifact hash or image ID (hex) in every prove/verify output and results row, and print expected vs. actual on a verification mismatch. Source of truth: Spec 03 §5 rule 4 and Spec 04 §3.2 rule 6. *Why:* a non-Docker RISC Zero build made a Colab receipt unverifiable on the Mac (2026-12-10).
- **2D DoS Accounting (`WU` + `VCU`)**: Every verification routine must return or account for its deterministic Verification Cost Units (`10 VCU` Schnorr / FN-DSA-512, `15 VCU` ML-DSA-44, `60 VCU` SHRIMPS / SHRINCS), enforcing the `80,000 VCU` block ceiling (1 VCU = 5 µs worst case; Spec 02 §4 is the source of truth).

---

## Testing Requirements

Every feature task must ship with all four test tiers:

1. **Deterministic Golden Vector Tests**: Fixed BIP-39 mnemonic -> exact derived keys, `P2MR` Merkle root (`bc1z...` / `bcrt1z...`), and valid witness serialization verified across runs.
2. **Bit-Flip & Malleability Negative Tests**: Flipping 1 random bit in signature, public key, control block, or `sighash` bytes, as well as appending `0x00` trailing bytes, must fail verification 100% of the time.
3. **Lifecycle State-Transition Tests (`S0 -> S1 -> S2`)**: Verify that `S1` rejects outputs paying legacy scripts while allowing upgraded `P2MR` outputs, and `S2` disables raw suite spending while `FailoverSelector` seamlessly spends via orthogonal backup leaves without changing the `P2MR` address.
4. **Resource & FFI Safety Checks**: Measure verifier heap usage (`<= 4 MB`) and test null/oversized pointers across `bitagile-ffi` entry points.
