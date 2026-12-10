# Implement: P1b

Work in order. Each checkpoint must pass before you continue.

1. **Prerequisite check**: confirm that P1a's `review.md` says **PASS** (its three requested changes, lockfiles, the `accelerators` label, and sourced security parameters, are done first), and that `./research/stark-spike/run.sh a` still runs. If either fails, stop.

### Proving-device constraint (added 2026-12-09 after the P1a review)

P1a measured RISC Zero 3.1.0 CPU-only proving inside the Gemini sandbox at about 10 kHz (~100–115 s per 2^20-cycle segment). The full Seed-Lifting relation (PBKDF2 with 2048 iterations plus secp256k1) is expected to need far more cycles than Benchmark B, so under those conditions every proving run would hit the 60-minute cap. Therefore:

- **Gemini does**: the guest, the native reference, the executor-only runs with cycle counts for every variant, the negative test, and `run.sh c` wiring. Proving under the cap is attempted only for `C2-pbkdf-1` and `C2-pbkdf-64`.
- **The project owner runs** the remaining proving variants on a **Google Colab GPU (CUDA)** using a notebook Gemini prepares (see "Colab GPU proving" below). Rows are labeled `device=cuda`, `device=metal`, or `device=cpu` in the `accelerators` column. Never mix devices in one row.

### Colab GPU proving (owner decision, 2026-12-09)

RISC Zero 3.x has a `cuda` cargo feature (implies `prove`; requires the CUDA toolkit, which Colab GPU runtimes ship with). Gemini builds the pieces; the owner runs them in Colab.

- **Host feature.** Add a host cargo feature `cuda` that enables `risc0-zkvm/cuda` and proves **in-process** (`default_prover()` with the local prover), not through the `r0vm` IPC client used in P1a. Record `prover_backend=local-cuda` in the raw prove JSON. The default build (no feature) must stay exactly as in P1a.
- **Device selection.** `run.sh` reads `BITAGILE_PROVER_DEVICE` (already read by `run.sh` since P1a's fix; extend it, don't add a second variable) (`cpu` default, `cuda`, `metal`) and passes it into the row's `accelerators` column as `;device=<x>`, and the GPU model into `hardware` (e.g. `Colab NVIDIA L4 24GB + <CPU model>`, from `nvidia-smi --query-gpu=name,memory.total --format=csv,noheader`).
- **Notebook.** Extend the existing `research/stark-spike/colab/stark_spike_cuda.ipynb` (added in PR #12; don't create a second notebook), with these cells in order:
  1. Print `nvidia-smi`, `nvcc --version`, CPU model, RAM. Fail early if no GPU.
  2. Install Rust via rustup and the RISC Zero toolchain via `rzup` at **exactly** the version pinned in `zkvm/Cargo.lock` (3.1.0 unless P1a's lockfile says otherwise).
  3. Anonymous `git clone https://github.com/bitagile/BitAgile` and `git checkout <commit>` (a form field; default = the P1b commit). No GitHub credentials in the notebook.
  4. Optional: mount Google Drive and set `CARGO_TARGET_DIR` there so the long CUDA kernel build is cached across sessions.
  5. `cargo build --release -p host --features cuda`.
  6. Executor-only sanity run for `C1-seed` (must match the native Q).
  7. Prove variants from cheapest to most expensive with the 60-minute cap per run: B (16× ML-DSA-44, composite + succinct), then C2-pbkdf-512, C1-seed, C2-mnemonic. Each run appends its row immediately so a disconnect doesn't lose earlier rows.
  8. Zip `results/results.csv` rows produced in this session, `results/raw/*` logs, and the **succinct receipts** (for verification on the Mac) into one archive and offer it for download.
- **GPU memory.** If proving runs out of GPU memory (likely on a 16 GB T4), retry with a smaller segment size (`segment_limit_po2` 19, then 18) and record the value in `notes`. Prefer an L4 or A100 runtime if available.
- **Verification stays on the reference Mac.** Verifier time and RSS are consensus-relevant and must be measured on the same machine as P1a: the owner runs `host verify <receipt>` (via `run.sh`'s verify path) on the downloaded succinct receipts. Proving rows record Colab hardware; verifying rows record the Mac.
- **Caveat to carry into P1d.** A data-center GPU is not a consumer laptop. Colab times show whether Seed-Lifting proving is *feasible at all*; they don't answer the PRD's "≤ 10 min on a consumer laptop" question. Seed-ownership proofs must be generated where the seed lives (the holder's own machine), never by a service.
- The handoff must include an estimated proving time per variant on CPU, derived from cycle counts and P1a's measured seconds per segment, labeled **estimated**.

### Reproducible guest builds (added 2026-12-10, required)

A Colab CUDA receipt failed to verify on the reference Mac because the guest image ID differed between machines (`methods/build.rs` builds without Docker, so the ELF embeds machine-specific paths). Fix this before any new proving run:

- Build every guest reproducibly with Docker on every machine (Mac, Colab, sandbox): `RISC0_USE_DOCKER=1`, or `risc0_build::embed_methods_with_options` with `DockerOptions`. The Colab notebook must install Docker or otherwise use the same reproducible build; if Docker is unavailable on Colab, document the alternative and prove that the image IDs match.
- Add `host image-id` that prints the hex image ID of each guest (`mldsa_verify`, `mldsa_verify` accel, `seed_lift`, `seed_lift` accel).
- Record `image_id` (hex) in every prove and verify JSON and in the CSV `notes` column.
- On a verify mismatch, `host verify` prints both the receipt's claimed image ID and the locally expected one.
- Acceptance: the image IDs printed on the Mac and in Colab are identical, and a receipt proved in Colab verifies on the Mac. Include both outputs in the handoff.
- After this lands, the owner re-runs the Colab notebook. Benchmark B's succinct receipt is then verified on the Mac to fill in the missing Mac verify time (P1a review addendum). The earlier attempt to prove B locally on the Mac through `r0vm` IPC failed after ~43 min (`rx len failed`, Metal apparently not used); don't rely on local Mac proving.

### Notebook follow-ups from the review of PR #12 (required)

- Default `REPO_BRANCH = "main"` and `gpuType = "L4"` in the notebook metadata.
- Implement the GPU out-of-memory retry: on a CUDA OOM, retry with `segment_limit_po2` 19, then 18, and record the value in `notes`.
- Pin the RISC Zero Rust toolchain in `rzup install rust <version>` to the version recorded in `zkvm/README.md`.
- Build guests reproducibly in Colab too (see the section above); print the image IDs right after the build step.
- Stage B already has CUDA rows in `results.csv`. Re-run it only to obtain receipts built with the reproducible guest, and label those rows with the new `image_id`.

### Git rules (required)

- Work on a branch named `feat/p1b-seed-lifting`. Commit with `git commit -s` (DCO sign-off on every commit).
- Open a PR into `main` but **do not merge it**. Write `handoff.md` in the same PR. The owner merges only after Claude's `review.md` says PASS.

2. **Native reference first**
   - In the host, implement the full relation natively with standard crates (`bip39`, `bitcoin` or `bip32` + `k256`/`secp256k1`).
   - Add a test asserting the BIP-86 vector for `m/86'/0'/0'/0/0` from the "abandon … about" mnemonic.
   - Checkpoint: the test passes.
3. **Guest `seed_lift`**
   - Write a pure-Rust guest. Use crates that build for the RISC Zero target, such as `hmac`, `sha2`, `pbkdf2`, and `k256`.
   - Check the current RISC Zero docs for accelerated `sha2`/`k256` patch crates for your exact version, and put them behind a cargo feature `accel`.
   - Checkpoint: the executor-only run for C1 matches the native Q. Record the cycle counts for C1 and C2.
4. **Host CLI**: add `prove C {C1-seed|C2-mnemonic|C2-pbkdf-N} {composite|succinct} [--accel]` and `negative C`. Reuse P1a's `verify` and measurement code; don't fork it.
5. **run.sh c**
   - Order the runs from cheapest to most expensive: C2-pbkdf-1, C2-pbkdf-64, C1-seed (with and without `--accel`), C2-pbkdf-512, then C2-mnemonic.
   - Apply the 60-minute cap with `timeout`/`gtimeout`. Record `timeout` rows instead of aborting.
6. **Report**: regenerate `results.md` with the R6 comparison table.
7. **Regression check**: re-run `./research/stark-spike/run.sh a` and confirm that row's results are in line with P1a's. Note any drift above 20%.
8. **Handoff**: write `handoff.md` (parent design §6), then stop.

## Validation commands (put all of them in the handoff, with exit codes)

```bash
cd research/stark-spike/zkvm && cargo test --release
./research/stark-spike/run.sh c
cd research/stark-spike/zkvm && cargo run --release -p host -- negative C; echo "exit=$?"   # must be non-zero
./research/stark-spike/run.sh a
git status --short
```

## Rules

Same as P1a: no commit, no push, allowed paths only. If you're blocked for more than about 1 hour, document it under "Open issues" and stop.
