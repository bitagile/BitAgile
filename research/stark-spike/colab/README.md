# Google Colab CUDA Prover Runner (`stark_spike_cuda.ipynb`)

Runs RISC Zero `3.1.0` CUDA proving for Benchmarks B and C (`C2-pbkdf-512`, `C1-seed`, `C2-mnemonic`) on a Google Colab GPU (default **NVIDIA L4 24GB**; T4 16GB supported with automatic `--segment-limit-po2` 19 -> 18 OOM fallback).

## Canonical Docker-Built Guest ELFs (Mac <-> Colab)

Colab's unprivileged container cannot run a Docker daemon, and native non-Docker RISC Zero builds produce different ELFs on aarch64 macOS vs. x86_64 Linux. To guarantee cross-platform verifiable receipts per Spec 03 §5 rule 4:

- Canonical guest ELFs are built with `RISC0_USE_DOCKER=1` (`risczero/risc0-guest-builder:r0.1.97.0`, `--platform=linux/amd64`), verified across `ubuntu-latest` CI (`.github/workflows/guest-repro.yml`) and aarch64 macOS, and stored in `research/stark-spike/zkvm/guest-elfs/` alongside `SHA256SUMS.txt`.
- Right after building the CUDA host in Cell 5, the notebook verifies every `.bin` file's SHA-256 against `guest-elfs/SHA256SUMS.txt`, sets `BITAGILE_GUEST_ELF_DIR=research/stark-spike/zkvm/guest-elfs`, and fails fast if `host image-id` differs from `research/stark-spike/results/raw/zkvm_image_ids.json`.

## Verifying Downloaded Succinct Receipts on the Reference Mac

After downloading the `.tar.gz` bundle from Colab and extracting `receipts/`:

```bash
cd research/stark-spike/zkvm
# Canonical Docker build (or set BITAGILE_GUEST_ELF_DIR=$PWD/guest-elfs)
RISC0_USE_DOCKER=1 RISC0_BUILD_LOCKED=1 cargo build --release --locked -p host

# Confirm image IDs match results/raw/zkvm_image_ids.json
./target/release/host image-id

# Verify Benchmark B succinct receipt (16x ML-DSA-44)
./target/release/host verify /path/to/zkvm_cuda_B_succinct_accel.receipt --accel --iters 10

# Verify Benchmark C succinct receipts (Seed-Lifting)
./target/release/host verify /path/to/zkvm_cuda_C_C1-seed_succinct_accel.receipt --bench C --variant C1-seed --accel --iters 10
./target/release/host verify /path/to/zkvm_cuda_C_C2-pbkdf-512_succinct_accel.receipt --bench C --variant C2-pbkdf-512 --accel --iters 10
./target/release/host verify /path/to/zkvm_cuda_C_C2-mnemonic_succinct_accel.receipt --bench C --variant C2-mnemonic --accel --iters 10
```

On any mismatch, `host verify` prints both `expected_image_id` and `claimed_image_id` and exits non-zero.
