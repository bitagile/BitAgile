# Review: P1b — Seed-Lifting rescue relation (Benchmark C)

- **Reviewer**: Claude
- **Date**: 2026-12-10
- **Reviewed**: PR #18, commit `a0bbbc3` (DCO signed-off ✅)
- **Verdict**: **PASS** (re-review 2026-12-10 of `fb33233`). Original verdict: CHANGES REQUESTED

## What I re-ran

| Check | Result |
| :--- | :--- |
| `cargo test --release` in `zkvm/` (fresh target dir) | 3/3 pass, incl. `bip86_test_vector_matches_native` |
| `host image-id` built from a **different checkout path** (`BitAgile-pr18` vs. Gemini's `AI/BitAgile`) and a fresh target dir | all 4 image IDs **identical** to `results/raw/zkvm_image_ids.json` ✅ |
| Absolute paths in guest ELFs | only paths from RISC Zero's prebuilt std (`/Users/administrator/...`, `/home/remi/...`), identical for every user; none from this machine ✅ |
| `results.csv` field counts | 21 on every row ✅ |
| Paths changed | allowed paths plus `env.sh`, `gen_report.py` (shared harness; accepted) |

## Guest review (`methods/seed-lift*/src/main.rs`)

Correct against BIP-32 / BIP-86 / BIP-341: master key from `HMAC-SHA512("Bitcoin seed", seed)`; hardened and normal child steps (normal steps use the compressed parent pubkey); `P` normalized to even Y; `Q = P + H_TapTweak(x(P))·G`; `assert_eq!(x(Q), target_output_key)`. `target_output_key`, `sighash`, and `path` are committed to the journal; the private witness is not. Requires ≥ 1 hardened step. The negative test fails inside the guest as required.

## Changes requested (blocking)

1. **Restore the P1a rows.** The two accepted P1a rows `A mldsa44_1x_{composite,succinct}_accel` were **overwritten** with the single-run regression check (succinct: 339.4 s median of 3 → 442.2 s single run). These are also a different program now (new image ID; 16.7% fewer cycles from the new release profile). Put the P1a rows back unchanged and add the regression results as **new** variants (e.g. `mldsa44_1x_succinct_accel_p1b`) with their `image_id`.
2. **The notebook must fail fast on an image-ID mismatch.** It writes `image_ids_colab.json` but never compares it with `results/raw/zkvm_image_ids.json`. Right after the build, compare the two and `raise` on any difference, printing both. Mac (aarch64) vs. Colab (x86_64 Linux) is the one reproducibility case not yet proven; without this check a whole GPU run can again produce receipts the Mac can't verify.

## Notes (not blocking)

- **`accelerators` column.** Rows now carry `;device=cpu` there; the P1a fix put the device in `notes` only. Pick one convention for all rows (preferred: precompiles only in `accelerators`).
- **Docker path untested.** `RISC0_USE_DOCKER=1` produces a *different* image-ID set from the canonical non-Docker build. State in `zkvm/README.md` which build is canonical (non-Docker, pinned toolchain + `-Z remap-cwd-prefix`) and that Docker builds are not comparable.
- **`C1-seed` accel could have been proved in the sandbox** (2 segments, cheaper than `C2-pbkdf-64`). Colab will cover it.
- `scalar_from_be_bytes_strict` reduces `I_L` mod n instead of rejecting `I_L ≥ n` as BIP-32 specifies. Probability ~2⁻¹²⁷, harmless for the benchmark; rename or make it strict.

## Findings to carry into P1d

- **The relation as specified (C1, from the 64-byte seed) is cheap: 981,268 cycles, 2 segments** with the `sha2`/`k256` precompiles (13.9 M without them). Estimated ~2–4 min to prove on a laptop CPU, which would meet the PRD's ≤ 10 min consumer-laptop target. To be confirmed by an actual prove.
- **PBKDF2 dominates C2:** 63.8 M cycles (65 segments) for 2,048 iterations, because RISC Zero accelerates SHA-256 but not SHA-512. C1 is sufficient for soundness (a quantum attacker can't invert HMAC-SHA512 from the public key), so the product track should prove C1, not C2.
- **Proof size is unchanged by the relation:** the succinct receipt is 223,402 B (journal 88 B), still 3.4× over the 65,536 B cap; verify ~10.1 ms on the M4 Pro, 2.5× over 4 ms. Off-chain seed-ownership proofs don't have the cap problem.

## Re-review (2026-12-10, commit `fb33233`)

| Blocking item | Result |
| :--- | :--- |
| 1. Restore P1a rows | ✅ `A mldsa44_1x_{composite,succinct}_accel` are byte-identical to `main` before P1b (`694c073`); the regression run is kept as `*_accel_p1b`. All 36 rows have 21 fields. |
| 2. Notebook image-ID check | ✅ Cell 6 compares the Colab `host image-id` output with `results/raw/zkvm_image_ids.json` and raises before any proving (stages run in cell 8). |

Non-blocking notes from the first review remain open (the `accelerators` column convention, documenting the canonical non-Docker build, the strictness of `scalar_from_be_bytes_strict`).

### Process

PR #18 was merged at `a0bbbc3` **before** the fix commit `fb33233` was pushed, so `main` was missing the fixes. They reach `main` through the review PR that carries this file. Merge only after `review.md` says PASS; branch protection plus a review-gate check would enforce that.

## Addendum (2026-12-11): reproducibility does not hold across platforms

The Colab L4/T4 runs built all four guests on x86_64 Linux and got **different image IDs** from the reference Mac (aarch64), even though two checkout paths on the Mac matched. The non-Docker build therefore does not satisfy Spec 03 §5 rule 4. My first review only tested reproducibility on one machine and missed this.

- Workaround: commit `a12a13c` (`host export-elfs`, `BITAGILE_GUEST_ELF_DIR`). Colab proves with the Mac-built ELFs, so its receipts verify on the Mac.
- Fix: follow-up task `12-11-p1b2-reproducible-guests-crossplatform` (canonical Docker build, two-platform CI check).
- For P1d: cross-platform reproducibility of the verifying key is a real engineering cost of the zkVM option and has to be counted.

## Addendum (2026-12-11): Benchmark C proved on Colab L4, verified on the reference Mac

Run by Claude with the Colab CLI on an NVIDIA L4, branch `fix/prebuilt-guest-elfs` @ `0c9e0db`. Guests were loaded from the Mac-exported ELFs (`BITAGILE_GUEST_ELF_DIR`). The notebook's image-ID check passed for all four guests. Bundle: `bitagile_stark_spike_cuda_nvidia_l4_20261210_173528Z.tar.gz` (kept locally by the owner, not committed).

| Variant (succinct, sha2+k256 precompiles) | Cycles / segments | Prove, L4 (1 run) | Proof bytes | Verify, Colab Xeon | **Verify, reference Mac** |
| :--- | ---: | ---: | ---: | ---: | ---: |
| C1-seed (64-byte seed) | 1,114,112 / 2 | **5.0 s** | 223,402 | 23.1 ms | **12.36 ms** |
| C2-pbkdf-512 *(non-standard)* | 17,825,792 / 17 | 61.1 s | 223,402 | 23.2 ms | 12.53 ms |
| C2-mnemonic (2,048 iters) | 67,633,152 / 65 | 232.6 s | 223,402 | 23.2 ms | 12.71 ms |
| B 16× ML-DSA-44, accel (`_repro`) | 41,943,040 / 40 | 142.2 s | 224,260 | 23.2 ms | **12.40 ms** |
| B 16× ML-DSA-44, sw (`_repro`) | 96,468,992 / 92 | 323.0 s | 224,260 | 23.1 ms | 12.57 ms |

- All five succinct receipts verify on the Mac (`host verify --iters 10`). `target_output_key` for C1 and C2-mnemonic is the BIP-86 vector `a60869f0…`; C2-pbkdf-512 gives a different key, as expected for a non-standard iteration count.
- Mac verifier RSS (raw, `/usr/bin/time -l`, one verify): 7.06 MiB (C1), 6.89 MiB (B) against a 2.78 MiB no-op baseline, i.e. ≈ 4.1–4.3 MiB net. That is slightly above the 4 MiB target and higher than P1a's 2.27 MiB net; the ELF-loading override adds memory. Measure again once guests are reproducible and embedded.
- The Mac verify time is ~12.4 ms against P1a's 10.05 ms for the same seal size. A different run on the same machine, same receipt size; treat ~10–12.5 ms as the range.
- Prove times here are **one run** (the notebook asks for 3; the C path recorded 1). Treat them as indicative.
- The notebook prunes earlier rows for the same bench/variant/device. The new B rows would have replaced the accepted 2026-12-10 L4 rows, so they were renamed `*_repro` and the earlier rows kept unchanged. Follow-up: stop the notebook and `run.sh` from deleting existing rows.

### Findings for P1d
- **C1 (the relation as specified) proves in ~5 s on an L4.** The executor shows 2 segments; P1a/P1b CPU data (~55–115 s per segment on the M4 Pro without Metal) puts a laptop CPU at roughly 2–4 min. That is inside the PRD's ≤ 10 min consumer-laptop target, **estimated** until a laptop run is measured.
- **The off-chain seed-ownership product is technically viable**: seconds on a GPU, minutes on a laptop CPU, ~218 KB proof, ~12 ms verify.
- **On-chain `0xc6` via RISC Zero still fails** on size (3.4× the 65,536 B cap), verify latency (~3× the 4 ms budget), Poseidon2-only commitments, and a proven soundness of 41.57 bits.
