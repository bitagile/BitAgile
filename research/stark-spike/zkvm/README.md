# RISC Zero zkVM ML-DSA-44 Spike (`P1a`)

Standalone RISC Zero workspace measuring the proving cost, proof size, verification latency, and verifier peak RSS of FIPS 204 **ML-DSA-44** signature verification inside the RISC Zero `rv32im` zkVM:
- **Benchmark A**: 1 ML-DSA-44 verification (`n = 1`)
- **Benchmark B**: 16 ML-DSA-44 verifications in a single batch proof (`n = 16`)

## 1. Recorded Toolchain & Crate Versions

- **`rzup`**: `0.6.0`
- **`cargo-risczero` / `r0vm` / `risc0-zkvm`**: **`3.1.0`** (`risc0-build 3.0.7`, `risc0-zkp 3.0.6`, `risc0-circuit-rv32im 4.1.0`, `risc0-circuit-keccak 4.1.0`)
- **RISC Zero Guest Rust Toolchain**: `1.97.0` (`riscv32im-risc0-zkvm-elf`)
- **Host Rust Toolchain**: `rustc 1.95.0`
- **FIPS 204 Crate (shared identically across host and guest)**: RustCrypto `ml-dsa = "0.1.2"` (`#![no_std]`, `#![forbid(unsafe_code)]`, pure integer NTT verification)
- **Proving Mode**: `ExternalProver` (`ipc`) delegating to the prebuilt `r0vm 3.1.0` binary installed by `rzup` (CPU proving under sandbox where Metal IOKit is unavailable; prebuilt macOS `r0vm` links `Metal.framework` by default, recorded in `accelerators` / `notes` per Phase 1 Design §3.8).
- **Commitment Hash Constraint (Design D6)**: In `risc0-zkvm 3.1.0`, `ProverOpts::composite().with_hashfn("sha-256")` panics with `provided ProverOpts has unsupported hashfn value of "sha-256"; supported hashfn values are: "poseidon2"`. Both `composite` and `succinct` receipts therefore use `poseidon2` commitments.

## 2. Acceleration Modes Measured (`PRD R4`)

1. **Software baseline (`accelerators=none`)**: Unmodified pure-Rust `ml-dsa 0.1.2` (`shake 0.1.0` / `keccak 0.2.2` software permutation) and pure-Rust `sha2 0.10.9` in the guest.
2. **Precompile-accelerated (`accelerators=keccak+sha2-precompile`, `--features accel`)**:
   - Journal `SHA256(pk_i || msg_i)` routed to RISC Zero's hardware SHA-256 circuit via `risc0_zkvm::sha::Impl::hash_bytes`.
   - `keccak 0.2.2` 24-round `f1600` permutation routed on `target_os = "zkvm"` to `risc0_zkvm::guest::env::risc0_keccak_update`, leveraging RISC Zero's dedicated Keccak STARK coprocessor (`risc0-circuit-keccak 4.1.0`) for all FIPS 204 `ExpandA` (`SHAKE128`) and `SampleInBall`/`H` (`SHAKE256`) calls.

## 3. Build & Reproduction

```bash
# Run deterministic vector unit tests on host
cd research/stark-spike/zkvm
cargo test --release

# Run Benchmark A (n = 1) and Benchmark B (n = 16) end-to-end from repo root
./research/stark-spike/run.sh a
./research/stark-spike/run.sh b

# Negative tamper checks (flips 1 bit of sig_0; verifies all_valid == false and exits non-zero)
cd research/stark-spike/zkvm
cargo run --release -p host -- negative A
cargo run --release -p host -- negative B
```
