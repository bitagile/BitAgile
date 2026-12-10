# Google Colab CUDA Prover Runner (`stark_spike_cuda.ipynb`)

Runs RISC Zero `3.1.0` CUDA proving for Benchmarks B and C (`C2-pbkdf-512`, `C1-seed`, `C2-mnemonic`) on a Google Colab GPU (default **NVIDIA L4 24GB**; T4 16GB supported with automatic `--segment-limit-po2` 19 -> 18 OOM fallback).

## Reproducible Guest Builds (Mac <-> Colab)

Colab's unprivileged container does not run a Docker daemon, so both the reference Mac and Colab build the four RISC Zero guests reproducibly using:
- Pinned RISC Zero Rust toolchain (`rzup install rust 1.97.0`, `cpp 2024.1.5`)
- Locked guest `Cargo.lock` files (`RISC0_BUILD_LOCKED=1`)
- Deterministic `rustc` flags in each guest `Cargo.toml`: `-C strip=symbols -Z location-detail=none -Z remap-cwd-prefix=/src` (`debug = false`, `lto = "thin"`, `codegen-units = 1`)

Right after building in Colab, Cell 5 prints `host image-id`. Confirm the four hex IDs match the reference Mac output before trusting cross-machine verification.

## Verifying Downloaded Succinct Receipts on the Reference Mac

After downloading the `.tar.gz` bundle from Colab and extracting `receipts/`:

```bash
cd research/stark-spike/zkvm
cargo build --release -p host

# Confirm image IDs match Colab's image_ids_colab.json
./target/release/host image-id

# Verify Benchmark B succinct receipt (16x ML-DSA-44)
./target/release/host verify /path/to/zkvm_cuda_B_succinct_accel.receipt --accel --iters 10

# Verify Benchmark C succinct receipts (Seed-Lifting)
./target/release/host verify /path/to/zkvm_cuda_C_C1-seed_succinct_accel.receipt --bench C --variant C1-seed --accel --iters 10
./target/release/host verify /path/to/zkvm_cuda_C_C2-pbkdf-512_succinct_accel.receipt --bench C --variant C2-pbkdf-512 --accel --iters 10
./target/release/host verify /path/to/zkvm_cuda_C_C2-mnemonic_succinct_accel.receipt --bench C --variant C2-mnemonic --accel --iters 10
```

On any mismatch, `host verify` prints both `expected_image_id` and `claimed_image_id` and exits non-zero.
