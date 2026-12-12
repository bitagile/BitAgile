# Implementation Plan: Sprint 4′B (`12-13-s4b-chaos-drill-and-benchmarks`)

1. **Implement `bitagile-demo-cli`**:
   - Add `src/bin/bitagile-demo-cli.rs` to `crates/agile-p2mr-wallet` supporting `derive`, `sign-spend` (including `--leaf-profile default|bip441compat` and `--simulate-counter-rollback` via `test-mock-stateful`), and `bench-verify`.
   - Ensure `#![forbid(unsafe_code)]`, zero `.unwrap()` in library code, and zero secret leakage in outputs.
2. **Implement `tests/sim_algo_compromise.py`**:
   - Build the 4-epoch chaos state machine (`Epoch 1`..`Epoch 4`), negative consensus checks (`InvalidS1DrainOutput`, `SuiteDisabled`, `bad-blk-vcu`), `(0xc8, 0xca)` regression pass, and RPC client for `--mode local-signet` / `--mode public-signet`.
   - Generate deterministic `results/sprint4_chaos_benchmark.{md,csv,json}` embedding `libbitagile_verify_sha256` and `git_commit`.
3. **Unit & Regression Tests**:
   - Write `tests/test_sim_algo_compromise.py` verifying CLI determinism, all 4 crisis transitions, 2D `WU`/`VCU` math, and output report schemas.
4. **Verification & Handoff**:
   - Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --offline -- -D warnings`, `cargo test --workspace --offline`, `python3 tests/sim_algo_compromise.py`, and `python3 -m unittest tests/test_sim_algo_compromise.py -v`.
   - Write 7-section `.trellis/tasks/12-13-s4b-chaos-drill-and-benchmarks/handoff.md`.
