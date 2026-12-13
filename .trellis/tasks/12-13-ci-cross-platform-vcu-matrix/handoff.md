# Handoff: Cross-Platform (`x86_64` Linux & `aarch64` macOS) Consensus Parity, ASan/UBSan & VCU Calibration CI

## 1. Summary

Completed `12-13-ci-cross-platform-vcu-matrix`, implementing the GitHub Actions cross-platform matrix workflow (`.github/workflows/bitagile-ci-and-vcu-bench.yml`), the zero-dependency consensus parity & `VCU` calibration tool (`scripts/ci_verify_vcu_and_vectors.py`), and its unit suite (`tests/test_ci_verify_vcu_and_vectors.py`).

## 2. Deliverables & Paths

Strictly scoped to `.github/workflows/bitagile-ci-and-vcu-bench.yml`, `scripts/ci_verify_vcu_and_vectors.py`, `tests/test_ci_verify_vcu_and_vectors.py`, and `.trellis/tasks/12-13-ci-cross-platform-vcu-matrix/**` (100% disjoint from all open PRs and sibling branches):

- `.github/workflows/bitagile-ci-and-vcu-bench.yml` — three-job GitHub Actions workflow (`consensus-and-vcu-matrix` across `ubuntu-24.04` `x86_64-linux` and `macos-15` `aarch64-macos`; `cross-platform-vcu-parity-gate` verifying bit-identical consensus digests/VCUs across architectures; and `reproducible-linux-verifier-check` verifying deterministic `libbitagile_verify.a` SHA-256 across independent target dirs).
- `scripts/ci_verify_vcu_and_vectors.py` — `capture` and `compare` subcommands using exact integer ceiling math (`ceil_div(ns, 5000)`) under `1 VCU = 5 µs`.
- `tests/test_ci_verify_vcu_and_vectors.py` — unit test verifying live `capture`, cross-platform `compare` `VCU` calibration (`max(x86_64_p95_vcu, aarch64_p95_vcu)`), zero secret material, and immediate failure on any consensus `total_vcu` or `wtxid` divergence.
- `.trellis/tasks/12-13-ci-cross-platform-vcu-matrix/{task.json, prd.md, design.md, implement.md, implement.jsonl, check.jsonl, handoff.md}`.

## 3. Verification Commands & Outputs

- `python3 -m unittest tests/test_ci_verify_vcu_and_vectors.py -v`: **exit code 0** (`Ran 1 test in 3.977s — OK`).
- `python3 scripts/ci_verify_vcu_and_vectors.py capture --iterations 50 ...`: **exit code 0** (`14` deterministic consensus cases verified; Apple M4 Pro implied p95 `VCU`: `0xc0 = 4 <= 10`, `0xc2 = 13 <= 15`, `0xc4 = 104 > 60 *(recalibrate)*` with `247.58 ms <= 400 ms` full `4M WU` block verification time).
- Workflow YAML structure & least-privilege `contents: read` audit: **PASS**.

## 4. Key Design Decisions

- **`cargo fetch --locked` Prefetch + Strict `--offline` Execution**: Guarantees every downstream build, lint, test, and `verify_asan_ubsan.sh` step executes air-gapped against `Cargo.lock` on GitHub Actions runners.
- **Deterministic Build Path Remapping (`--remap-path-prefix` + `ZERO_AR_DATE=1` + `SOURCE_DATE_EPOCH`)**: Proves `libbitagile_verify.a` builds bit-for-bit identically across distinct build paths on Linux `x86_64` (`Spec 04 §3.2 rule 6`).

## 5. Acceptance Criteria Checklist (`prd.md`)

- [x] `python3 -m unittest tests/test_ci_verify_vcu_and_vectors.py -v` exits `0` with live `capture`, cross-platform `compare`, and consensus-divergence rejection verified.
- [x] `.github/workflows/bitagile-ci-and-vcu-bench.yml` covers `ubuntu-24.04` (`x86_64`) and `macos-15` (`aarch64`) consensus, ASan/UBSan, `VCU` calibration, and reproducible `libbitagile_verify.a` checks.

## 6. Review Notes

- Branch: `ci/cross-platform-vcu-benchmark-matrix` (stacked on `feat/s4b-chaos-drill-and-benchmarks` `e53279a` / PR #36 so `bitagile-demo-cli` and `verify_asan_ubsan.sh` run end-to-end in CI immediately).

## 7. Next Steps

- Push `ci/cross-platform-vcu-benchmark-matrix` and open its PR to trigger the live GitHub Actions `ubuntu-24.04` (`x86_64`) vs. `macos-15` (`aarch64`) `SLH-DSA-SHA2-128s` `VCU` calibration artifact run.
