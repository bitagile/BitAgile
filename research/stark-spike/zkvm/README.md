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
- **Proving Mode**: `ExternalProver` (`ipc`) delegating to the prebuilt `r0vm 3.1.0` binary installed by `rzup`. All recorded measurements ran **CPU-only** inside the macOS sandbox (where Metal IOKit is unavailable); `accelerators` records only active guest precompiles (`none` or `keccak+sha2-precompile`), and `notes` explicitly records `prover=ipc(r0vm-3.1.0,cpu-only;metal-unavailable-in-sandbox)`.
- **FRI & Soundness Parameters (Verified from Locked Crate Sources)**:
  - `risc0-zkp 3.0.6` (`src/lib.rs:40-51`): `QUERIES = 50`, `INV_RATE = 4` (blowup $2^2$), `FRI_FOLD = 16` (`FRI_FOLD_PO2 = 4`), `FRI_MIN_DEGREE = 256`, `BabyBear` degree-4 extension.
  - `risc0-zkp 3.0.6` (`src/prove/soundness.rs:25-30`) & `risc0-zkvm 3.1.0` (`src/host/server/prove/tests.rs:1100-1134`): at `DEFAULT_SEGMENT_LIMIT_PO2`, `toy_model_security = 97.14` bits (conjectured), `conjectured_strict = 74.88` bits, `proven = 41.57` bits.
- **Commitment Hash Constraint (Design D6)**: In `risc0-zkvm 3.1.0`, `ProverOpts::composite().with_hashfn("sha-256")` panics with `provided ProverOpts has unsupported hashfn value of "sha-256"; supported hashfn values are: "poseidon2"`. Both `composite` and `succinct` receipts therefore use `poseidon2` commitments.

## 2. Acceleration Modes Measured (`PRD R4`)

1. **Software baseline (`accelerators=none`)**: Unmodified pure-Rust `ml-dsa 0.1.2` (`shake 0.1.0` / `keccak 0.2.2` software permutation) and pure-Rust `sha2 0.10.9` in the guest.
2. **Precompile-accelerated (`accelerators=keccak+sha2-precompile`, `--features accel`)**:
   - Journal `SHA256(pk_i || msg_i)` routed to RISC Zero's hardware SHA-256 circuit via `risc0_zkvm::sha::Impl::hash_bytes`.
   - `keccak 0.2.2` 24-round `f1600` permutation routed on `target_os = "zkvm"` to `risc0_zkvm::guest::env::risc0_keccak_update`, leveraging RISC Zero's dedicated Keccak STARK coprocessor (`risc0-circuit-keccak 4.1.0`) for all FIPS 204 `ExpandA` (`SHAKE128`) and `SampleInBall`/`H` (`SHAKE256`) calls.

## 3. Build & Reproduction

```bash
# Run deterministic vector unit tests on host (ML-DSA-44 + BIP-86 Seed-Lifting)
cd research/stark-spike/zkvm
cargo test --release

# Print reproducible guest image IDs (mldsa_verify, mldsa_verify_accel, seed_lift, seed_lift_accel)
cargo run --release -p host -- image-id

# Run Benchmark A (n = 1), B (n = 16), and C (Seed-Lifting) end-to-end from repo root
./research/stark-spike/run.sh a
./research/stark-spike/run.sh b
./research/stark-spike/run.sh c

# Negative tamper checks (flips 1 bit of sig_0 for A/B, or 1 bit of seed for C; exits non-zero)
cd research/stark-spike/zkvm
cargo run --release -p host -- negative A
cargo run --release -p host -- negative B
cargo run --release -p host -- negative C
```

## 4. Benchmark C (`P1b`: Seed-Lifting) & Cross-Platform Reproducible Guest Builds (`P1b-2`)

- **Guests**: `methods/seed-lift` (pure software `sha2`, `hmac`, `pbkdf2`, `k256`) and `methods/seed-lift-accel` (patched RISC Zero `sha2` `sha2-v0.10.9-risczero.0`, `k256` `k256/v0.13.4-risczero.1`, and `crypto-bigint` `v0.5.5-risczero.0`).
- **Variants**: `C1-seed` (64-byte seed -> BIP-32 `m/86'/0'/0'/0/0` -> BIP-341 TapTweak `Q`), `C2-mnemonic` (standard 2,048-iteration BIP-39 PBKDF2-HMAC-SHA512 + `C1-seed`), and non-standard scaling variants `C2-pbkdf-{1,64,512}`.
- **Canonical Build (Docker — Required for Verifying Keys / Spec 03 §5 Rule 4)**:
  - The **only** canonical build path is the containerized RISC Zero Docker build (`RISC0_USE_DOCKER=1`, `RISC0_BUILD_LOCKED=1`, `RISC0_DOCKER_CONTAINER_TAG=r0.1.97.0`), which compiles all four guests inside `risczero/risc0-guest-builder:r0.1.97.0` (`--platform=linux/amd64`) at `/src` using the committed guest `Cargo.lock` files.
  - `research/stark-spike/results/raw/zkvm_image_ids.json` stores the canonical Docker-built image IDs (`"build_mode": "canonical-docker"`).
  - Run `./research/stark-spike/zkvm/scripts/build_canonical_guests.sh` on any machine with Docker (aarch64 macOS or x86_64 Linux) to rebuild all four guests canonically, export `research/stark-spike/zkvm/guest-elfs/*.bin` + `SHA256SUMS.txt`, and print/update `zkvm_image_ids.json`.
- **Non-Canonical Local Build (Iteration Only)**:
  - Building without `RISC0_USE_DOCKER=1` compiles with the host's native `rzup` Rust toolchain. Although deterministic on a single host OS/arch, it produces **different** ELFs and image IDs on aarch64 macOS vs. x86_64 Linux and does **not** satisfy Spec 03 §5 rule 4.
  - `host image-id` explicitly labels non-Docker builds as `"build_mode": "non-canonical"` and prints a warning to `stderr`. Non-canonical receipts are not portable across platforms.
- **Cross-Platform CI & Manual aarch64 macOS Verification**:
  - `.github/workflows/guest-repro.yml` builds all four guests with `RISC0_USE_DOCKER=1` on `ubuntu-latest` (x86_64 Linux), asserts `build_mode == "canonical-docker"`, fails if any of the four image IDs differ from `results/raw/zkvm_image_ids.json` or if exported ELFs differ from `guest-elfs/SHA256SUMS.txt`, and uploads the canonical ELFs as a CI artifact.
  - Because GitHub-hosted macOS runners have limited Docker support, verify aarch64 macOS reproducibility manually on a Mac with Docker Desktop running:
    ```bash
    cd research/stark-spike/zkvm
    RISC0_USE_DOCKER=1 RISC0_BUILD_LOCKED=1 cargo build --release --locked -p host
    ./target/release/host image-id
    diff -u ../results/raw/zkvm_image_ids.json <(./target/release/host image-id)
    ```
- **Colab CUDA Path (`BITAGILE_GUEST_ELF_DIR`)**:
  - Google Colab containers cannot run Docker. `research/stark-spike/colab/stark_spike_cuda.ipynb` sets `BITAGILE_GUEST_ELF_DIR=research/stark-spike/zkvm/guest-elfs`, verifies every `.bin` file against `guest-elfs/SHA256SUMS.txt`, and checks `host image-id` against `results/raw/zkvm_image_ids.json` (failing fast on any mismatch) before proving. Receipts proved on Colab therefore verify identically on the reference Mac against the canonical Docker-built image IDs.
- **Verification Diagnostics**: `host verify` prints both `expected_image_id` and `claimed_image_id` on any verification mismatch.
