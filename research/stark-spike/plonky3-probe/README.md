# Plonky3 Fixed-Shape AIR Probe (`P1c`)

This standalone Cargo workspace measures the proof-size, verification-time, and verifier-memory lower bounds of a **fixed-shape FRI-STARK verifier** (Spec 03 §2.3 Option b) across standard symmetric hash commitments (**SHA-256** and **Keccak-256**) versus an algebraic hash (**Poseidon2**).

## 1. Pinned Plonky3 Revision & Component Inventory (`PRD R1`)

- **Repository**: `https://github.com/Plonky3/Plonky3.git`
- **Pinned Git Revision**: `0d803737b681774186cd283b1fd2d8e493655c82` (crate version `0.8.0`)
- **Serialization Format**: `postcard` (`postcard::to_allocvec` / `postcard::from_bytes`, matching `p3-examples/src/proofs.rs`)

### Inventory of `p3-*` Components at `0d803737b681774186cd283b1fd2d8e493655c82`

| R2 Matrix Dimension | Target Component | Status at Pinned Rev | Exact Crate & Type Used |
| :--- | :--- | :--- | :--- |
| **31-bit Prime Field** | `KoalaBear` ($p = 2^{31} - 2^{24} + 1$) | **Available** | `p3_koala_bear::KoalaBear` + degree-4 `BinomialExtensionField<KoalaBear, 4>` |
| *(Fallback Field)* | `BabyBear` / `Mersenne31` | Available (not needed) | `p3_baby_bear::BabyBear`, `p3_mersenne_31::Mersenne31` |
| **Workload AIR** | `Keccak-f[1600]` permutation AIR | **Available** | `p3_keccak_air::KeccakAir` (24 trace rows per Keccak-f permutation; trace width = 2,630 columns) |
| *(Alternative AIRs)* | `Blake3Air`, `Sha256Air`, `Poseidon2Air` | Available | `p3-blake3-air`, `p3-sha256-air`, `p3-poseidon2-air` |
| **Commitment Hash 1** | **SHA-256** (Spec 03 §2.1 native hash) | **Available** (with 4-lane ARMv8 SHA-2 SIMD) | `p3_sha256::{Sha256, Sha256Compress}` via `SerializingHasher<Sha256>` + `MerkleTreeMmcs` + `SerializingChallenger32` |
| **Commitment Hash 2** | **Keccak-256** (standard sponge hash) | **Available** | `p3_keccak::{KeccakF, Keccak256Hash}` via `PaddingFreeSponge<KeccakF, 25, 17, 4>` + `SerializingChallenger32` |
| **Commitment Hash 3** | **Poseidon2** (algebraic baseline) | **Available** | `p3_koala_bear::Poseidon2KoalaBear<16>` & `<24>` + `DuplexChallenger` |
| **FRI Presets** | `default` (examples high-arity) & `sec100` ($\ge 100$-bit full-STARK) | **Available** | `p3_fri::FriParameters` + `p3_uni_stark::{ConjecturedSecurity, StarkSecurityParams}` |

## 2. Build & Reproduction

From a clean checkout of `BitAgile`:

```bash
export CARGO_NET_GIT_FETCH_WITH_CLI=true

# 1. Run unit tests (2^10 round-trip + tamper rejection across SHA-256, Keccak-256, Poseidon2)
cd research/stark-spike/plonky3-probe
cargo test --release

# 2. Run the full R2 matrix (2^16, 2^18, 2^20 rows x {sha256, keccak256, poseidon2} + sec100 preset + R4 footprint)
./run.sh
```

## 3. Verifier Footprint Measurement Method (`PRD R4`)

1. **Stripped Verify-Only Binary Size**:
   `src/bin/verify_only.rs` links only `postcard` deserialization and `p3_uni_stark::verify` (omitting `p3_uni_stark::prove` and random trace generation). `run.sh` builds `cargo build --release --bin verify-only`, copies the Mach-O executable to a temporary path, strips debug/symbol tables via `/usr/bin/strip -x`, and measures exact byte size via `stat -f%z`.
2. **Verify-Path Non-Test Rust Lines of Code**:
   `run.sh` queries `cargo tree -e normal --prefix none` to extract the exact set of `p3-*` crates transitively reachable from `plonky3-probe` / `verify-only` (excluding `p3-keccak-air` workload-specific trace generators when reporting core verifier vs total), locates each crate's source directory in the pinned `0d803737` checkout, and counts non-blank, non-comment, non-`#[cfg(test)]` Rust lines across `src/**/*.rs`.
