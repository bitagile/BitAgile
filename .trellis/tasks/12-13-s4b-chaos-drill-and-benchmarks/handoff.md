# Handoff: Sprint 4′B — `bitagile-demo-cli`, Three-Break Chaos Rehearsal & 2D Benchmark Report

## 1. Summary

Completed `12-13-s4b-chaos-drill-and-benchmarks` (Wave 1 of `12-13-sprint4-public-signet-demo`), delivering the deterministic Rust transaction/benchmark CLI (`bitagile-demo-cli`) and the zero-dependency Python 3 chaos rehearsal & 2D (`4 MWU` vs `80,000 VCU`) throughput benchmark runner (`tests/sim_algo_compromise.py`):

1. **`bitagile-demo-cli` (`crates/agile-p2mr-wallet/src/bin/bitagile-demo-cli.rs`)**:
   - Enforces `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]`, emitting zero secret material (no mnemonics, seeds, or private keys) in any CLI output or temporary file.
   - Implements `derive`, `sign-spend`, `verify-tx`, and `bench-verify` across both `default` `(0xc0, 0xc2, 0xc4)` and collision-free `bip441compat` `(0xc0, 0xc8, 0xca)` leaf profiles, including full SegWit (`nVersion=2`, `marker=0x00, flag=0x01`) transaction serialization (`txid`, `wtxid`, `WU`, `vB`) and live `AtomicCounterStore` disk-corruption rollback recovery (`CounterRollbackDetected -> StatelessSlhDsaFallback`).
2. **Three-Break Chaos Rehearsal & Benchmark Exporter (`tests/sim_algo_compromise.py` + `results/sprint4_chaos_benchmark.{md,csv,json}`)**:
   - Proves **100% fund survival with zero receive-address rotation** on Signet (`tb1zwjennf3zglxws0dxylpmg02z6v77jse3z7f74kjkf7pte4pckl2qftynyu` under `default`; `tb1zjc82quyrrupjwh6g5fmvyx2dgxwr38e7ga35re78zwn7ctp99vfsrxrttq` under `bip441compat`) across 4 crisis epochs (`All S0 -> 0xc0 S1 Drain-Only -> 0xc0 S2 Disabled -> 0xc2/0xc8 S2 Canary Disabled + WAL Rollback Recovery to 0xc4/0xca SLH-DSA-SHA2-128s`), verifying all 11 adversarial consensus rejections (`InvalidS1DrainOutput`, `SuiteDisabled`, and `1,334 x 60 = 80,040 VCU > 80,000 VCU` `VcuBudgetExceeded`).

## 2. Deliverables & Paths

Strictly scoped to `s4b`'s allowed paths (zero overlap with `s4a`'s `inquisition/**`):

- `crates/agile-p2mr-wallet/Cargo.toml` — registered `[[bin]] name = "bitagile-demo-cli"` (`required-features = ["test-mock-stateful"]`) without adding external dependencies or modifying `Cargo.lock`.
- `crates/agile-p2mr-wallet/src/bin/bitagile-demo-cli.rs` — deterministic derivation, SegWit transaction/witness builder, WAL rollback recovery simulator, consensus verifier, and integer-nanosecond microbenchmark CLI.
- `tests/sim_algo_compromise.py` — dual-mode (`--mode local-harness | public-signet`) Python 3 stdlib chaos rehearsal & Markdown/CSV/JSON benchmark exporter.
- `tests/test_sim_algo_compromise.py` — automated `unittest` suite validating 4-epoch zero-address-change survival, `(0xc8, 0xca)` parity, 2D `WU`/`VCU` math, provenance hashes, and zero secret leakage.
- `results/sprint4_chaos_benchmark.{md,csv,json}` — reproducible benchmark artifacts recording `git_commit` and `libbitagile_verify_sha256`.
- `.trellis/tasks/12-13-s4b-chaos-drill-and-benchmarks/{task.json, prd.md, design.md, implement.md, implement.jsonl, check.jsonl, handoff.md}`.

## 3. Verification Commands, Empirical Measurements & Provenance

Executed on Apple Silicon (`aarch64-apple-darwin`, `rustc 1.95.0`, release optimization):

- `cargo fmt --all -- --check`: **exit code 0**
- `cargo clippy --workspace --all-targets --all-features --offline -- -D warnings`: **exit code 0** (0 warnings)
- `python3 tests/sim_algo_compromise.py --mode local-harness --iterations 100`: **exit code 0**
- `python3 -m unittest tests/test_sim_algo_compromise.py -v`: **exit code 0** (`Ran 3 tests in 4.332s — OK`)
- **Recorded Artifact Provenance**:
  - `libbitagile_verify.a` SHA-256: `e133a644a79ea84c2e77d49c2d6298b39bbf1899acfb9fe2fb362c393914b6c6`
- **Key Measured 2D Capacity & Verification Figures (`100` timed iterations/suite)**:
  - **Epoch 1 (`0xc0` Schnorr `S0`)**: `137 B` witness, `117 vB` (`465 WU`), `10 VCU`, `8,000` max tx/blk (`VCU`-bound vs `8,600` by `WU` -> `13.33 TPS`), **`16.33 µs` median / `24.25 µs` p95** (~`130.6 ms` full-block verification at `8,000` inputs).
  - **Epoch 2 (`0xc0` Schnorr `S1` self-healing drain + `OP_RETURN`)**: `137 B` witness, `158 vB` (`629 WU`), `10 VCU`, `6,357` max tx/blk (`WU`-bound -> `10.60 TPS`).
  - **Epoch 3 (`0xc2`/`0xc8` `ML-DSA-44` `S0` after `0xc0 -> S2`)**: `3,844 B` witness, `1,055 vB` (`4,220 WU`), `15 VCU`, `947` max tx/blk (`WU`-bound vs `5,333` by `VCU` -> `1.58 TPS`), **`61.54 µs` median / `67.17 µs` p95** (~`58.3 ms` per `4 MWU` block).
  - **Epoch 4 (`0xc4`/`0xca` `SLH-DSA-SHA2-128s` `S0` after `0xc2 -> S2` + WAL rollback recovery)**: `7,998 B` witness, `2,094 vB` (`8,374 WU`), `60 VCU`, `477` max tx/blk (`WU`-bound vs `1,333` by `VCU` -> `0.80 TPS`), **`503.79 µs` median / `523.96 µs` p95** (~`240.3 ms` per `4 MWU`-full block, well inside the `400 ms` target!).

## 4. Empirical Calibration Finding for Spec 02 §4 (`SLH-DSA-SHA2-128s` VCU)

- Spec 02 §4 provisionally tagged `SLH-DSA-SHA2-128s` at `60 VCU` (`[UNMEASURED — Phase 1]`, `4×` `ML-DSA-44`'s `15 VCU`).
- On Apple M4 Pro (`fips204 0.4.6` vs `fips205 0.4.1`, pure-Rust integer-only release build), `SLH-DSA-SHA2-128s` verification median (`503.79 µs`) is **`8.19×`** `ML-DSA-44` (`61.54 µs`).
- Because each `SLH-DSA-SHA2-128s` witness is `7,998 B` (`8,374 WU` total single-input tx weight, or at least `~8,160 WU` per additional input in a multi-input transaction), Bitcoin's `4,000,000 WU` block weight limit physically caps a block to **`<= 490` `SLH-DSA-SHA2-128s` inputs** (`490 * 503.79 µs ≈ 247 ms < 400 ms` on M4 Pro). On slower `x86_64` commodity hardware (`~2×` slower SHA-256 without ARMv8 SHA2 extensions), `490` inputs would take `~490 ms` unless `SLH-DSA-SHA2-128s` VCU is calibrated to `120–160 VCU` (capping blocks to `500–666` `0xc4` inputs). We preserved Spec 02's normative `60 VCU` untouched in code and record this empirical calibration finding for Spec 02 v0.3.1 review.

## 5. Acceptance Criteria Checklist (`prd.md`)

- [x] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --all-features --offline -- -D warnings` pass with zero warnings.
- [x] `python3 tests/sim_algo_compromise.py --mode local-harness` exits `0` across both `default` `(0xc2, 0xc4)` and `bip441compat` `(0xc8, 0xca)` profiles with `zero_address_change = True`, `100%` fund survival, WAL rollback recovery, and all 11 negative consensus assertions passing.
- [x] `python3 -m unittest tests/test_sim_algo_compromise.py -v` passes (`3/3` tests `OK`), confirming zero secret material in `results/sprint4_chaos_benchmark.{md,csv,json}` and complete provenance recording.

## 6. Review Notes

- Branch: `feat/s4b-chaos-drill-and-benchmarks` (stacked on `feat/r3-inquisition-deployment` `5926165` / PR #33).
- Zero file overlap with `feat/s4a-signet-runtime-packaging`.

## 7. Next Steps

- Wire `s4a` and `s4b` together in Wave 2 (`12-13-s4c-public-signet-and-repro-kit`) and freeze the resulting cross-implementation vectors & Delving walkthrough draft in Wave 3 (`12-13-s4d-vectors-and-delving-post`).
