# Review: P1a — RISC Zero ML-DSA-44 benchmarks A + B

- **Reviewer**: Claude
- **Date**: 2026-12-09
- **Reviewed**: commit `5cf8e63` (merged to `main` via PR #7 before this review)
- **Verdict**: **PASS** (re-review 2026-12-09 of commit `3e8d10b`, PR #10). Original verdict: CHANGES REQUESTED

## What I could and could not re-run

- The RISC Zero toolchain (`rzup` / `r0vm`) is not installed in the reviewer's environment, so proving and verification were **not** re-run. The review is based on code, raw logs, and internal consistency.
- Paths changed: only `research/stark-spike/` and the handoff ✅. No files over 1 MB committed ✅. `results.csv` has 21 columns, every row is complete, and there are 4 A rows and 4 B rows ✅.
- Internal consistency: the raw `zkvm_A_*_prove.json` files match the CSV (e.g. succinct-accel: 3 runs 413.9 / 319.4 / 339.4 s, median 339.4 s; 222,668 B seal + 37 B journal) ✅.

## Accepted results

- Benchmark A (n = 1): the succinct receipt is **223,300 B** (3.41× over the 65,536 B cap), verifies in **~10 ms** (2.5× over the 4 ms budget), and uses **~2.3 MiB** of verifier RSS (fits the 4 MiB cap).
- Benchmark B (n = 16): proving hit the 60-minute CPU cap. Recording it as `timeout` follows design §3.7. The handoff's estimate that a 16-input succinct receipt would be ~223.8 KB (succinct seal size is constant) is reasonable, but it is **derived, not measured**, and P1d must label it that way.
- RISC Zero 3.1.0 only supports Poseidon2 commitments (`with_hashfn("sha-256")` panics). That is a genuine finding against Spec 03 §2.1.

## Changes requested

1. **Commit the lockfiles (blocks the reproducibility criterion).** `zkvm/.gitignore` ignores `Cargo.lock` and `methods/guest/Cargo.lock`, so nothing pins the exact `risc0-*` and `ml-dsa 0.1.2` dependency graph that was measured. Remove both entries from `.gitignore`, regenerate the locks against the same versions, and commit them.
2. **Fix the `accelerators` column.** `run.sh` (lines 116 and 172) appends `+metal(r0vm-default)` / `r0vm-metal-default` to every A/B row. Yet the handoff says proving ran on **CPU** because Metal was blocked by the sandbox, and the raw prove JSON says `prover_backend: ipc` with no Metal. Record what actually ran, e.g. `keccak+sha2-precompile;prover=r0vm-ipc;device=cpu`. Regenerate the 8 rows and `results.md`.
3. **Source the security and FRI parameters.** `security_bits_claimed = "98 (conjectured, risc0-v3.1 default)"` and `fri_params = "...queries=50..."` are hard-coded strings in `run.sh` with no source. Either cite the RISC Zero 3.1 source or docs they come from (file and line, or URL) in `zkvm/README.md`, or change the cells to `[UNVERIFIED] ...`.

## Notes (not blocking)

- **Prove times are CPU-only and pessimistic.** About 10 kHz (~100–115 s per segment) is far below what the reference Mac does with Metal. They are valid as "CPU-only" numbers, but they must not be quoted as "RISC Zero proving time on an M4 Pro". If the owner re-runs B outside the Gemini sandbox with Metal, record it as an extra variant (`device=metal`) rather than overwriting the CPU rows.
- **Process.** PR #7 was merged before review, and commit `5cf8e63` has no DCO `Signed-off-by`, which `CONTRIBUTING.md` requires. Don't rewrite history on `main`. Future commits must use `git commit -s`, and should merge only after `review.md` says PASS.
- The Trellis task status is still `planning`; it was never started via `task.py start`.

## Re-review

After items 1–3, Claude re-checks the diff (lockfiles present, labels match the raw JSON, parameters sourced) and updates this file to PASS. No re-measurement is required.

## Re-review (2026-12-09, commit `3e8d10b`, PR #10)

| Requested change | Result |
| :--- | :--- |
| 1. Commit lockfiles | ✅ `zkvm/Cargo.lock`, both guest locks, and the vendored crate's lock are committed; `.gitignore` no longer excludes them. Locked: `risc0-zkvm 3.1.0`, `ml-dsa 0.1.2`. |
| 2. Fix `accelerators` | ✅ The column now holds only guest precompiles (`none` / `keccak+sha2-precompile`). The device moved to `notes` (`prover=ipc(r0vm-3.1.0,cpu-only;...)`), overridable through `BITAGILE_PROVER_DEVICE`. P3 rows untouched. |
| 3. Source the parameters | ✅ Checked against docs.rs: `risc0-zkp 3.0.6` `src/lib.rs` has `QUERIES = 50`, `INV_RATE = 4`, `FRI_FOLD = 16`; the `risc0-zkvm 3.1.0` soundness tests assert toy-model **97.14**, conjectured-strict **74.88**, proven **41.57** bits. |

### Carry into P1d

- RISC Zero's own soundness tests give **proven 41.57 bits** and **conjectured-strict 74.88 bits**. The commonly quoted ~97 bits is a *toy-model* figure. Any consensus argument for a zkVM verifier has to confront that gap; it weakens option (a) beyond the size and latency results.

### Process (still open)

- Commit `3e8d10b` again has no DCO `Signed-off-by`, and PR #10 was again merged before re-review. Not blocking for research code, but both must stop before any code lands under `crates/`.

## Addendum: Benchmark B measured on Colab GPU (2026-12-10)

Run by the project owner with `research/stark-spike/colab/stark_spike_cuda.ipynb` on an NVIDIA L4 (23 GiB) + Xeon 2.2 GHz (12c), from `main` @ `fdd99fc`. Archive: `bitagile_stark_spike_cuda_nvidia_l4_20261210_040204Z.tar.gz` (kept by the owner, not committed).

| Variant (device=cuda) | Prove | Proof bytes | Per input | vs native ML-DSA-44 (3,732 B) | Verify (Colab Xeon CPU) | Verifier net RSS |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| 16× succinct, accel | 154.6 s | 224,260 | 14,016 B | **+275.6%** (3.76×) | 23.1 ms | 2.88 MiB |
| 16× succinct, sw | 337.9 s | 224,260 | 14,016 B | +275.6% | 23.0 ms | 2.75 MiB |
| 16× composite, accel | 113.3 s | 11,478,927 | 717 KB | — | 1,171 ms | 25.6 MiB |
| 16× composite, sw | 243.9 s | 25,886,826 | 1.6 MB | — | 2,636 ms | 52.3 MiB |

Checks done by the reviewer:
- Receipt SHA-256 of both downloaded succinct receipts matches the `receipt_sha256` in the prove JSON.
- Negative tamper runs rejected in both modes (`NEGATIVE_TEST_REJECTED`).
- The derived P1a estimate (~223,780 B for a 16-input succinct receipt) is now **measured**: 224,260 B (seal 222,668 B, identical to n = 1; journal 517 B).

Conclusions for P1d:
- **Aggregation does not pay at N = 16 with RISC Zero.** A succinct receipt costs ~3.8× the witness bytes of 16 native ML-DSA-44 signatures, and is 3.42× over the 65,536 B cap. The ≥ 60% saving target fails by a wide margin. Break-even vs native would need N ≈ 60 inputs per proof, and the cap is still exceeded at any N.
- Succinct verify time is constant in N (same seal); it is machine-dependent: ~10 ms on the M4 Pro (n = 1, P1a) vs ~23 ms on the Colab Xeon. **Pending:** verify the two CUDA succinct receipts on the reference Mac. The reviewer environment has no RISC Zero toolchain; the owner runs `host verify <receipt>` there.
- GPU proving makes 16× ML-DSA-44 practical (~2.5 min on an L4). Proving time is no longer the blocker for option (a); size, verify latency, Poseidon2-only commitments, and the proven 41.57-bit bound are.

Data fix in the same change: 8 A/B rows in `results.csv` had 22 fields because commit `3e8d10b` hand-edited `notes` with an unquoted comma (`ipc(r0vm-3.1.0,cpu-only;...)`). The Colab run rewrote the file with Python's `csv` module; the committed file now has 21 fields on every row. The original P1a review's field check was wrong (it tested values, not extra keys) and missed this.

### Mac verification attempt (2026-12-10): image ID mismatch

Verifying `zkvm_cuda_B_succinct_accel.receipt` on the reference Mac (RISC Zero toolchain installed via `rzup`: cargo-risczero 3.1.0, r0vm 3.1.0, rust 1.97.0) failed with `claim digest does not match the expected digest`. The receipt is not invalid. The Mac's locally built guest has a different image ID from the Colab build: `methods/build.rs` calls `risc0_build::embed_methods()` without Docker, so the guest ELF depends on the build machine (absolute source paths, toolchain). Neither run recorded its image ID.

Consequences and required fixes (for P1b, which reuses this harness):
1. **Build guests reproducibly.** Set `RISC0_USE_DOCKER=1` (or `embed_methods_with_options` with `DockerOptions`) on every machine, Colab included, so the image ID is identical everywhere.
2. **Record the image ID** (hex) in every prove and verify JSON and in `notes`, and have `host verify` print the expected ID on mismatch.
3. **Finding for P1d / Spec 03:** a verifying key that changes with the build machine is unusable in consensus. Any `0xc6` design must specify a reproducible build for the program/AIR behind `air_vk_hash`, with the hash checkable by third parties.

Until then, the Mac verify time for Benchmark B is **not measured**. Expected ≈ P1a's 10 ms (same 222,668 B succinct seal, same recursion circuit), but that is a derived figure.

### Local Mac proving attempt (2026-12-10): failed

Proving B (succinct, accel) on the reference Mac through the default `r0vm` IPC prover aborted after 2,608 s wall / 18,576 s user CPU (~7 cores busy, 10.4 GB peak RSS) with `prove_with_opts failed: rx len failed` (the `r0vm` side closed the connection). The CPU/wall ratio suggests Metal was not used. No crash report was found. Owner decision: don't prove on this Mac or on the shared Hetzner/Verda servers; fill in the Mac verify time after P1b's reproducible-build fix and the next Colab run.
