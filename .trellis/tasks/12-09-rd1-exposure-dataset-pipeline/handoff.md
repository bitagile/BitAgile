# Handoff: Track D1 — Full-Chain Quantum Exposure Dataset Pipeline (`tools/exposure-pipeline` & `data/exposure/`)

## 1. Summary

Implemented BitAgile Track D1 (`12-09-rd1-exposure-dataset-pipeline`), the deterministic full-chain UTXO public-key exposure dataset pipeline backing the Bitcoin Quantum Exposure Dashboard (`docs/influence-plan.md` §3). Extracted Track M's pure classification logic into `tools/exposure-core` (keeping all `exposure-scanner` CLI behavior and tests 100% unchanged), built the 6-stage `tools/exposure-pipeline` workspace binary (`#![forbid(unsafe_code)]`), authored the versioned methodology (`data/exposure/METHODOLOGY.md`) and JSON Schema (`data/exposure/schema/dataset.v1.schema.json`), and verified deterministic serialization, R4 reconciliation abort-on-mismatch, resumable Stage 3 checkpoints, Bitcoin Core v2 `utxo.dat` binary decompression, and JSON Schema v1 compliance completely offline.

## 2. Deliverables & Paths

- `tools/Cargo.toml` & `tools/Cargo.lock` — Cargo workspace uniting `exposure-core`, `exposure-scanner`, and `exposure-pipeline` (migrated lockfile from `tools/exposure-scanner/Cargo.lock` to workspace root).
- `tools/exposure-core/{Cargo.toml, src/lib.rs}` — Pure, I/O-free classification crate exporting `OutputKind`, `OutputType`, `ExposureClass`, `RiskTier`, `ItemFlag`, `UtxoInfo`, `ScriptHistory`, `Classification`, `classify()`, and allocation-free `classify_utxo()`.
- `tools/exposure-scanner/{Cargo.toml, src/classify.rs}` — Refactored to re-export `exposure_core::*`; all 6 existing Track M tests pass with zero assertion changes.
- `tools/exposure-pipeline/Cargo.toml` & `src/{lib.rs, main.rs, error.rs, rpc.rs, snapshot.rs, spkset.rs, history.rs, aggregate.rs, dataset.rs}`:
  - `snapshot.rs`: Streaming O(1)-RAM parser for Bitcoin Core `26.0`–`29.x` `dumptxoutset` v2 (`b"utxo\xff"`, version `2`), implementing `CompactSize`, base-128 `VARINT`, `AmountCompression`, and `ScriptCompression` special formats `0x00..0x05` (including secp256k1 point decompression for uncompressed 65-byte `P2PK` types `0x04`/`0x05`) plus raw scripts `>= 6`.
  - `spkset.rs`: Lock-free sorted `Vec<[u8; 16]>` (`SHA256(scriptPubKey)[0..16]`) paired with a 1-bit-per-key `Vec<AtomicU8>` spent bitmap and atomic binary disk persistence.
  - `history.rs`: Bounded-concurrency (`--concurrency 4` default) `getblock <hash> 3` scanner over heights `0..=H` recording `ever_spent` bits and per-height UTC creation years (`block_years.bin`) with atomic wave checkpoints (`history_checkpoint.json` + `spent_bits.bin`).
  - `aggregate.rs`: Stages 4 & 5 bucket aggregator (`totals`, `by_tier`, `by_class`, `by_output_type`, `by_creation_year`, configurable `satoshi_era_p2pk` at `height_threshold = 54316`, and 128-bit integer half-to-even `exposed_share_bp`).
  - `dataset.rs` & `rpc.rs`: R4 exact reconciliation (`totals.sats == gettxoutsetinfo.total_amount`, `totals.outputs == txouts`, `base_blockhash == getblockhash(H)` using pure integer decimal/scientific BTC-to-sats parsing), recursively sorted-key JSON emission, `.sha256` & `.meta.json` sidecars, and ordered `data/exposure/index.json`.
- `tools/exposure-pipeline/tests/{pipeline_tests.rs, regtest_e2e.rs, fixtures/regtest_sample_v2.utxo}` — Committed v2 binary UTXO fixture (`12` coins across all compressed `0..5` and raw script templates), 7 offline unit/schema/R4/checkpoint tests, and `BITCOIND_RPC_URL`-gated 5-class regtest double-run byte-identity test.
- `data/exposure/METHODOLOGY.md` — `methodology_version: 1` covering long- vs. short-exposure definitions, `ever_spent` determination, creation-year & Patoshi `54,316` convention (citing Sergio Demián Lerner 2013/2019 and Jameson Lopp, explicitly noting May 2010 != end-of-2010 and making no ownership claim), and all 6 mandatory R6 limitations (including the $< 10^{-22}$ 128-bit birthday collision bound).
- `data/exposure/schema/dataset.v1.schema.json` — Strict JSON Schema v1 (`additionalProperties: false`) for D2 dashboard consumption.

## 3. Verification Commands & Outputs

Executed from `/Users/isaac/workspace/AI/BitAgile` (`rustc 1.95.0`, Apple M4 Pro, zero network during `--offline` test run; local `bitcoind` binary not installed on this workstation, so `regtest_e2e` verified gated skip path cleanly):

1. `cd tools && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --offline`
   - `cargo fmt --all -- --check`: **PASS** (exit code `0`)
   - `cargo clippy --workspace --all-targets -- -D warnings`: **PASS** (0 warnings, exit code `0`)
   - `cargo test --workspace --offline`: **PASS** (`15 passed; 0 failed`: `1` in `exposure-core`, `7` in `exposure-pipeline/tests/pipeline_tests.rs`, `1` in `exposure-pipeline/tests/regtest_e2e.rs`, `5` in `exposure-scanner/tests/scanner_tests.rs`, `1` in `exposure-scanner/tests/regtest_it.rs`; exit code `0`)
2. `git status --short` (verified on staged tree prior to commit)
   - Only allowed Track D1 paths under `tools/`, `data/exposure/`, and `.trellis/tasks/12-09-rd1-exposure-dataset-pipeline/handoff.md` staged; zero per-address files under `data/exposure/`.
   - Exit code: `0`

## 4. Mainnet Execution Runbook & Operational Resource Estimates (R8)

### Prerequisites for the Project Owner's Mainnet Run
- **Bitcoin Core node**: Version **`26.0` through `29.x`** (`v2` `dumptxoutset` format), **unpruned** (`prune=0` so historical block undo data is present for `getblock <hash> 3`). `-txindex=1` is **not** required.
- **Scratch disk (`--workdir`, outside the Git repo)**: **~16–20 GiB free** on local NVMe/SSD (`~11–13 GiB` for mainnet `utxo.dat` + `~3.2 GiB` for `spkset-<H>.keys` + `~30 MiB` for `spent_bits.bin` and `block_years.bin` checkpoints).
- **Peak RAM (`<= 16 GiB` R8 target)**: **`~3.5 – 6.8 GiB` peak RSS** at `N = 2.0 × 10^8` UTXOs (`Vec<[u8; 16]>` during Stage 2 collection + in-place `sort_unstable` + `25 MiB` atomic bitset + `1.8 MiB` `block_years` table + 4–8 concurrent JSON block buffers — comfortably **< 50%** of the `16 GiB` R8 ceiling).
- **Expected Mainnet Runtime (local loopback RPC on NVMe)**:
  - Stage 1 (`dumptxoutset`): ~4–8 minutes.
  - Stage 2 (streaming `utxo.dat` + sorting 200M 16-byte keys): ~2–3 minutes.
  - Stage 3 (`getblock <hash> 3` across ~890,000–940,000 blocks at `--concurrency 8`): ~2.5–5.5 hours over local loopback RPC (resumable at 1,000-block chunk boundaries if interrupted).
  - Stages 4–6 + R4 reconciliation (`gettxoutsetinfo`): ~2–4 minutes.

### Exact Mainnet Command for the Project Owner

```bash
# 1. Build release binary inside tools/
cd tools
cargo build --release --locked -p exposure-pipeline

# 2. Run at chosen block height H (or omit --height to snapshot current tip).
#    Pass an external scratch directory to --workdir so raw utxo.dat stays outside the repo;
#    default RPC endpoint is local port 8332 (override via --rpc-url or BITCOIND_RPC_URL).
./target/release/exposure-pipeline run \
  --height 890000 \
  --workdir "$EXTERNAL_SCRATCH_WORKDIR" \
  --out ../data/exposure \
  --rpc-cookie "$BITCOIN_DATADIR/.cookie" \
  --concurrency 8 \
  --chunk-size 1000 \
  --satoshi-height-threshold 54316
```

## 5. Key Design Decisions & Deviations

- **Compact Sorted `[u8; 16]` + Lock-Free `AtomicU8` Bitmap (`SpkSet`)**: Instead of a `HashSet<[u8; 16]>` (which suffers power-of-two bucket overhead near `2^28` entries), sorting a flat `Vec<[u8; 16]>` in place keeps memory deterministic at `16.125 bytes/key` (`~3.23 GiB` for 200M distinct scripts) and lets Stage 3 worker threads call `binary_search` + `AtomicU8::fetch_or` without mutexes.
- **Workspace `Cargo.lock` Relocation**: Turning `tools/` into a Cargo workspace moved `tools/exposure-scanner/Cargo.lock` to `tools/Cargo.lock` (`git mv`) as required by Cargo workspace layout.

## 6. Review Notes

- Branch: `feat/rd1-exposure-dataset-pipeline` (stacked on `feat/rm-exposure-scanner` `4658fac` / PR #24).
- Not merged; ready for review alongside Track D2 (`12-09-rd2-exposure-dashboard-site`).

## 7. Next Steps

- Optional during review on a host with `bitcoind` installed: run `cd tools && BITCOIND_RPC_URL=... BITCOIND_RPC_COOKIE=... cargo test -p exposure-pipeline --test regtest_e2e -- --nocapture`.
- Run the mainnet command above on the owner's unpruned node to publish the first `<height>-<hash12>.json` snapshot into `data/exposure/` for Track D2.
