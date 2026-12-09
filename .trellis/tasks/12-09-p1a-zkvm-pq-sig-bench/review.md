# Review: P1a — RISC Zero ML-DSA-44 benchmarks A + B

- **Reviewer**: Claude
- **Date**: 2026-12-09
- **Reviewed**: commit `5cf8e63` (merged to `main` via PR #7 before this review)
- **Verdict**: **CHANGES REQUESTED** (small; the measurements themselves are accepted)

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
