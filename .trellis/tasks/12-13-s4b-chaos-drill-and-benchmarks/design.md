# Technical Design: Sprint 4′B — `bitagile-demo-cli` & `tests/sim_algo_compromise.py`

## Pure-Stdlib Python Orchestrator + Rust CLI Architecture

- **Zero external Python dependencies**: `tests/sim_algo_compromise.py` uses only Python 3.9+ standard library modules (`argparse`, `csv`, `hashlib`, `http.client`, `json`, `pathlib`, `subprocess`, `tempfile`, `time`, `unittest`), invoking `bitagile-demo-cli` for all BIP-32/SHAKE256 key derivation, BIP-341/342 Tapscript sighash construction, FIPS 204/205 signing, and WAL rollback simulation.
- **Secret-storage hygiene**: Per `.trellis/spec/backend/database-guidelines.md`, `bitagile-demo-cli` never writes mnemonics, 64-byte seeds, or private keys to JSON/CSV files; all intermediate secret buffers inside `bitagile-demo-cli` remain wrapped in `Zeroizing`.

## Block Throughput & 2D Bottleneck Math (`WU` vs `VCU`)

For each single-input, single-`P2MR`-output spend transaction (`non_witness_base_bytes` + `witness_total_bytes`):
- `tx_weight_wu = non_witness_base_bytes * 4 + segwit_marker_flag_2 + witness_serialized_bytes`
- `tx_vbytes = (tx_weight_wu + 3) // 4`
- `max_txs_by_wu = (4_000_000 - coinbase_reserve_wu) // tx_weight_wu`
- `max_txs_by_vcu = 80_000 // vcu_cost`
- `effective_max_txs_per_block = min(max_txs_by_wu, max_txs_by_vcu)`
- `effective_tps = effective_max_txs_per_block / 600.0` (reported to 2 decimal places in Markdown/CSV, with integer counts in JSON).

This directly quantifies why `0xc0` (`10 VCU`, `~156 vB`) is `VCU`-unconstrained (`WU`-bound at ~6,300 tx/block), whereas `0xc2` `ML-DSA-44` (`15 VCU`, `~1,082 vB`) is `WU`-bound (~920 tx/block) and `0xc4` `SLH-DSA-SHA2-128s` (`60 VCU`, `~2,121 vB`) sits near balanced `WU` (~470 tx/block) vs `VCU` (`1,333` inputs/block) limits.
