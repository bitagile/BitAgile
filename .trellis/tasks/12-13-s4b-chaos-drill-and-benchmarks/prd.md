# PRD: Sprint 4′B — `bitagile-demo-cli`, Three-Break Chaos Rehearsal & Benchmark Report Exporter

## Goal & User Value

Deliver the deterministic transaction/witness CLI helper (`bitagile-demo-cli`) and the Python 3 stdlib chaos rehearsal & benchmark suite (`tests/sim_algo_compromise.py`) specified in `docs/roadmap.md` Sprint 4′ and Spec 04 §2 / §4.

The runner proves that a single BIP-39 mnemonic funding a single Witness v2 `P2MR` (`tb1z...`) address moves **100% of its funds safely with zero address change** across three consecutive simulated cryptographic breaks (`0xc0 -> S1` drain-only -> `0xc0 -> S2` disabled -> `0xc2 -> S2` canary fast-track disabled with failover to `0xc4` `SLH-DSA-SHA2-128s`, including WAL counter rollback recovery), and exports reproducible `WU` / `VCU` / block-TPS / verification-latency tables to `results/sprint4_chaos_benchmark.{md,csv,json}`.

## Allowed Paths

Strictly disjoint from `inquisition/**` so `s4a` and `s4b` can run in parallel:
- `crates/agile-p2mr-wallet/Cargo.toml`
- `crates/agile-p2mr-wallet/src/bin/bitagile-demo-cli.rs`
- `Cargo.lock`
- `tests/sim_algo_compromise.py`
- `tests/test_sim_algo_compromise.py`
- `results/sprint4_chaos_benchmark.md`
- `results/sprint4_chaos_benchmark.csv`
- `results/sprint4_chaos_benchmark.json`
- `.trellis/tasks/12-13-s4b-chaos-drill-and-benchmarks/handoff.md`

## Functional Requirements

1. **`bitagile-demo-cli` (`crates/agile-p2mr-wallet/src/bin/bitagile-demo-cli.rs`)**:
   - Subcommands (JSON output over stdout, zero plaintext private keys written to disk):
     - `derive`: given a test mnemonic (or deterministic seed hex) and `--network signet|regtest` + `--leaf-profile default|bip441compat`, outputs the `tb1z...`/`bcrt1z...` `P2MR` address, `scriptPubKey`, Merkle root, and per-leaf control-block sizes.
     - `sign-spend`: given UTXO prevout metadata, destination `scriptPubKey`s, and active `S0/S1/S2` states (`--classical`, `--lattice`, `--hash`), runs `FailoverSelector` (or simulated WAL counter rollback test mode `--simulate-counter-rollback`) to construct a complete SegWit raw transaction hex, BIP-341/342 Tapscript sighash, selected suite telemetry, witness byte breakdown, virtual bytes (`vB`), and `VCU` cost.
     - `bench-verify`: runs `N` timed iterations (`N >= 100`) of integer-only verification for `0xc0`, `0xc2` (`ML-DSA-44`), and `0xc4` (`SLH-DSA-SHA2-128s`), emitting median/p95/max verification microseconds alongside the active `libbitagile_verify.a` SHA-256 (if provided) and git commit SHA.
2. **Dual-Mode Chaos Rehearsal (`tests/sim_algo_compromise.py`, Python 3 stdlib only)**:
   - `--mode local-harness`: drives end-to-end 4-epoch rehearsal + `80,000 VCU` block-cap saturation + `(0xc8, 0xca)` collision-free regression against either a local `bitcoind -signet` binary (`--bitcoind-bin`) when built, or the in-repo deterministic consensus verifier binary when running in fast CI without a compiled C++ daemon.
   - `--mode public-signet --rpc-url <url>`: replays or verifies the 4-epoch drill transactions and `getbitagileinfo` transitions against a live public BitAgile Signet node (`s4c`).
3. **Benchmark & Capacity Report (`results/sprint4_chaos_benchmark.{md,csv,json}`)**:
   - Columns / fields per suite and epoch: `epoch`, `leaf_profile`, `suite_id`, `alg_tag`, `witness_bytes`, `control_block_bytes`, `tx_weight_wu`, `tx_vbytes`, `vcu_cost`, `max_txs_per_block_by_wu` (`4,000,000 WU` cap), `max_txs_per_block_by_vcu` (`80,000 VCU` cap), `binding_bottleneck` (`WU` vs `VCU`), `effective_tps_10min_block`, `verify_median_us`, `verify_p95_us`, `git_commit`, and `libbitagile_verify_sha256`.

## Acceptance Criteria

1. `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --offline -- -D warnings`, and `cargo test --workspace --offline` pass with zero warnings.
2. `python3 tests/sim_algo_compromise.py --mode local-harness` exits `0`, asserting:
   - Identical `tb1z...` receive address across all 4 epochs (`100%` of test UTXOs recovered with zero address rotation);
   - Epoch 2 `S1` spend to `P2WPKH` and `P2TR` rejected (`InvalidS1DrainOutput`) while `S1` drain to self-healing 2-leaf `P2MR` succeeds;
   - Epoch 3 (`0xc0 = S2`) rejects `0xc0` (`SuiteDisabled`) and succeeds via `0xc2` `ML-DSA-44`;
   - Epoch 4 (`0xc0 = S2, 0xc2 = S2`) rejects `0xc2` (`SuiteDisabled`), recovers cleanly from a simulated WAL counter rollback, succeeds via stateless `0xc4` `SLH-DSA-SHA2-128s`, and rejects a synthetic `> 80,000 VCU` block (`bad-blk-vcu`);
   - Secondary pass under `--leaf-profile bip441compat` `(0xc8, 0xca)` succeeds end-to-end.
3. `python3 -m unittest tests/test_sim_algo_compromise.py -v` passes, validating schema completeness and reproducible `libbitagile_verify_sha256` provenance in `results/sprint4_chaos_benchmark.{md,csv,json}`.
