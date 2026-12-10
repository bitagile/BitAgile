# Handoff: P1b-2 — Cross-Platform Reproducible Guest Builds (Docker Canonical Build)

## 1. Summary

Implemented the canonical Docker guest build infrastructure, `non-canonical` vs. `canonical-docker` vs. `prebuilt-elf-dir` labeling in `host image-id`, the `ubuntu-latest` CI reproducibility workflow (`.github/workflows/guest-repro.yml`), the one-command canonical build/export script (`research/stark-spike/zkvm/scripts/build_canonical_guests.sh`), Colab canonical ELF loading + SHA-256 verification (`colab/stark_spike_cuda.ipynb` & `colab/README.md`), and updated documentation (`zkvm/README.md`).

**Blocked step (sandbox constraint)**: Executing `docker` (`/Applications/Docker.app/Contents/Resources/bin/docker`) inside the macOS agent sandbox fails with `Operation not permitted`, so the canonical Docker build (`RISC0_USE_DOCKER=1`) has **not** yet been executed on the Mac to populate `results/raw/zkvm_image_ids.json` and `research/stark-spike/zkvm/guest-elfs/*.bin` + `SHA256SUMS.txt`. Running `./research/stark-spike/zkvm/scripts/build_canonical_guests.sh` once on the host Mac outside the sandbox will generate those files and enable `.github/workflows/guest-repro.yml` to verify Mac (`aarch64`) vs. `ubuntu-latest` (`x86_64`) parity.

## 2. Files Changed

- `.github/workflows/guest-repro.yml` (new) — `ubuntu-latest` CI workflow building all four guests with `RISC0_USE_DOCKER=1` (`r0.1.97.0`), asserting `build_mode == "canonical-docker"`, comparing all four image IDs against `results/raw/zkvm_image_ids.json`, checking `guest-elfs/SHA256SUMS.txt`, and uploading the canonical ELFs artifact.
- `research/stark-spike/zkvm/methods/build.rs` — emits `BITAGILE_GUEST_BUILD_CANONICAL` (`1`/`0`) and `BITAGILE_GUEST_DOCKER_TAG` (`r0.1.97.0`/`none`) at compile time.
- `research/stark-spike/zkvm/methods/src/lib.rs` — exposes `GUEST_BUILD_CANONICAL: bool` and `GUEST_DOCKER_TAG: Option<&str>`.
- `research/stark-spike/zkvm/host/src/main.rs` — `host image-id` now reports `"build_mode"` (`"canonical-docker"`, `"non-canonical"`, or `"prebuilt-elf-dir"`) and `"docker_tag"`, and emits a `stderr` warning when built without `RISC0_USE_DOCKER=1`.
- `research/stark-spike/zkvm/scripts/build_canonical_guests.sh` (new) — single-command canonical Docker build, ELF export to `guest-elfs/`, `SHA256SUMS.txt` generation, and `results/raw/zkvm_image_ids.json` update.
- `research/stark-spike/zkvm/README.md` — documents canonical Docker build (Spec 03 §5 rule 4), non-canonical local iteration build, `.github/workflows/guest-repro.yml`, manual aarch64 macOS verification, and Colab `BITAGILE_GUEST_ELF_DIR` path.
- `research/stark-spike/colab/stark_spike_cuda.ipynb` — Cell 5 verifies SHA-256 checksums of `research/stark-spike/zkvm/guest-elfs/*.bin` against `SHA256SUMS.txt`, sets `BITAGILE_GUEST_ELF_DIR`, and fails fast if `host image-id` differs from `results/raw/zkvm_image_ids.json`.
- `research/stark-spike/colab/README.md` — updated to document canonical Docker-built guest ELFs and Mac verification.
- `.trellis/tasks/12-11-p1b2-reproducible-guests-crossplatform/handoff.md` (this file).

## 3. Commands Run

| Command | Exit Code | Result |
| :--- | ---: | :--- |
| `ls -la /Applications/Docker.app/Contents/Resources/bin/docker` | `0` (stderr) | `Operation not permitted` — Docker Desktop binary is outside the macOS agent sandbox. |
| `cd research/stark-spike/zkvm && cargo test --release -p host` | `0` | 3/3 unit tests passed (`bip86_test_vector_matches_native`, `flipped_seed_bit_changes_output_key`, `all_16_vectors_deterministic_and_verify_natively`). |
| `cd research/stark-spike/zkvm && cargo build --release -p host && ./target/release/host image-id` | `0` | Printed `"build_mode": "non-canonical"`, `"docker_tag": null`, all 4 IDs, and `WARNING: guest ELFs were built without RISC0_USE_DOCKER=1 (non-canonical; local iteration only)` on `stderr`. |
| `TMP_ELFS=$(mktemp -d) && ./target/release/host export-elfs "$TMP_ELFS" && BITAGILE_GUEST_ELF_DIR="$TMP_ELFS" ./target/release/host image-id` | `0` | Printed `"build_mode": "prebuilt-elf-dir"` with identical 4 IDs. |
| Python validation of `colab/stark_spike_cuda.ipynb` JSON and `compile()` of all code cells | `0` | `Notebook JSON & Python syntax: PASS`. |

## 4. Results

- **Verified `risc0-build 3.0.7` Docker mechanics (`src/docker.rs` & `src/lib.rs`)**:
  - `DEFAULT_DOCKER_TAG = "r0.1.97.0"` (`risczero/risc0-guest-builder:r0.1.97.0`), invoked with `docker build --platform=linux/amd64`, `WORKDIR /src`, and `cargo +risc0 build --release --locked`.
  - `encode_rust_flags` still calls `rzup::Rzup::new().get_default_version(&Component::RustToolchain)` on the host before invoking Docker, so `.github/workflows/guest-repro.yml` installs `rzup 0.6.0` + `rust 1.97.0` + `cpp 2024.1.5` prior to `RISC0_USE_DOCKER=1 cargo build --release --locked -p host`.
- **Non-canonical sandbox build output (`./target/release/host image-id`)**:
  ```json
  {
    "build_mode": "non-canonical",
    "docker_tag": null,
    "mldsa_verify": "4394c5b0a314fd9d6bd9677efece18814e511bd88ceb25dd79383817172cb766",
    "mldsa_verify_accel": "8e80656ca80349150e2d89e52f0cf2ed03aebcf32e8d56f965c59600fadc6031",
    "seed_lift": "28d1a5b25bba26c97063104a0fc602fb5f1000b699e08f23cdbd030edeee4855",
    "seed_lift_accel": "31ff20e1bf74b01629c55c6b165a2af6539622d68b3c87b049a8a9b459c135b9"
  }
  ```
- **Canonical Docker outputs (Mac aarch64 & `ubuntu-latest` x86_64)**: Pending host Mac execution of `./research/stark-spike/zkvm/scripts/build_canonical_guests.sh` outside the sandbox and GitHub Actions CI run on PR.

## 5. Correctness Evidence

- `host image-id` accurately distinguishes `"non-canonical"` (default local build, with stderr warning), `"prebuilt-elf-dir"` (`BITAGILE_GUEST_ELF_DIR` set), and `"canonical-docker"` (`RISC0_USE_DOCKER=1`).
- `cargo test --release -p host` passed 3/3 deterministic vector tests.
- All code cells in `colab/stark_spike_cuda.ipynb` parse as valid JSON and compile cleanly with Python's `compile()`.
- All 4 guest `Cargo.lock` files (`methods/{guest,guest-accel,seed-lift,seed-lift-accel}/Cargo.lock`) are committed for `--locked` Docker builds.

## 6. Deviations from `prd.md`

1. **Docker unavailable inside macOS agent sandbox**: R1 (Mac Docker build), R2 (ELF diff if Mac vs. Linux Docker IDs differ), R3 (`zkvm_image_ids.json` updated with Docker IDs), R4 (live CI pass + negative-change failure proof), and R5 (committing the 4 Docker-built ELFs under `research/stark-spike/zkvm/guest-elfs/`) require running Docker outside the sandbox. All code, CI workflow, build script, Colab notebook, and documentation changes are complete and ready for the host Mac Docker run.
2. **Branch base**: Branched `feat/p1b2-repro-guests` from `origin/fix/prebuilt-guest-elfs` (`0c9e0db`, which sits cleanly on `main` @ `634e169` and provides `a12a13c` `BITAGILE_GUEST_ELF_DIR` / `host export-elfs` plus this task's `prd.md`).

## 7. Open Issues / Risks

- **Action required on host Mac (outside sandbox) to finish P1b-2 acceptance criteria**:
  1. Run `./research/stark-spike/zkvm/scripts/build_canonical_guests.sh` with Docker Desktop running.
  2. Commit (`git commit -s`) `research/stark-spike/results/raw/zkvm_image_ids.json` and `research/stark-spike/zkvm/guest-elfs/{*.bin,SHA256SUMS.txt}` and push to `feat/p1b2-repro-guests`.
  3. Open the PR into `main` (do not merge), confirm `.github/workflows/guest-repro.yml` passes on `ubuntu-latest` (matching all 4 Mac Docker image IDs and `SHA256SUMS.txt`), and record both outputs in Section 4 of this `handoff.md`.
  4. Verify the CI negative test (temporarily changing 1 byte in a guest source without updating `zkvm_image_ids.json` fails CI, then revert).
