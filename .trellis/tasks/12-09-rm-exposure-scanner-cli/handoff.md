# Handoff: Track M — Exposure Scanner CLI (`tools/exposure-scanner`)

## 1. Summary

Implemented BitAgile component C3a (`tools/exposure-scanner/`), a standalone, offline-first Rust CLI (`[workspace]`, `#![forbid(unsafe_code)]`) that scans Bitcoin addresses and output descriptors across `mainnet`, `testnet`, `signet`, and `regtest`, classifies every output into long-exposure vs. short-exposure quantum risk per `design.md` §2, and produces `report.json` (`schema_version = 1` per `design.md` §3) and `report.md` (`design.md` §4).

## 2. Deliverables & Paths

- `tools/exposure-scanner/Cargo.toml` — standalone Cargo workspace (`bitcoin 0.32`, `miniscript 12`, `clap 4`, `serde`, `serde_json`, `thiserror`, `reqwest` blocking+rustls, `chrono`, `hex`, `base64`).
- `tools/exposure-scanner/Cargo.lock` — pinned lockfile.
- `tools/exposure-scanner/src/lib.rs` — library root with `#![forbid(unsafe_code)]`.
- `tools/exposure-scanner/src/main.rs` — CLI entrypoint (`clap`), exit codes `0` (ok), `2` (partial lookups), `1` (fatal error).
- `tools/exposure-scanner/src/error.rs` — typed `ScannerError` enum (`thiserror`).
- `tools/exposure-scanner/src/input.rs` — address list (`bc1...`, `raw:<script_hex>`) and descriptor (`wpkh`, `tr`, `pkh`, `sh(wpkh)`, `wsh(multi)`, `pk`) parser with strict private-key rejection (`xprv`/`tprv`/WIF) and zero raw-xpub logging.
- `tools/exposure-scanner/src/classify.rs` — pure, I/O-free classification function implementing every `design.md` §2 class (`P2PK_EXPOSED`, `P2TR_KEYPATH_EXPOSED`, `REUSED_HASH_EXPOSED`, `SCRIPT_REVEALED`, `HASH_PROTECTED`, `P2MR` with mainnet `P2MR_PRE_ACTIVATION_UNSAFE` T1 flag, `EMPTY`).
- `tools/exposure-scanner/src/backend/mod.rs` — `ChainBackend` trait.
- `tools/exposure-scanner/src/backend/rpc.rs` — default Bitcoin Core JSON-RPC backend (`scantxoutset` + temporary watch-only descriptor wallet `exposure-scan-<timestamp>` unloaded on drop; never touches existing wallets; documents rescan cost).
- `tools/exposure-scanner/src/backend/esplora.rs` — optional `--esplora-url` REST backend with mandatory stderr privacy warning (`ESPLORA_PRIVACY_WARNING`).
- `tools/exposure-scanner/src/backend/fixture.rs` — recorded JSON fixture backend for offline deterministic testing.
- `tools/exposure-scanner/src/report.rs` — `ExposureReport` (`report.json` v1 schema, descriptor-level `XPUB_SIBLING_EXPOSED` advisory flag) and `render_markdown` (`report.md` totals, top 20 holdings sorted T1 desc then T2 desc, migration guidance without claiming P2MR is live on mainnet).
- `tools/exposure-scanner/tests/scanner_tests.rs` — offline unit/CLI tests covering every `design.md` §2 class, `report.json` schema validation, `report.md` rendering, private-key rejection, xpub redaction, Esplora privacy warning, and exit codes `0` and `2`.
- `tools/exposure-scanner/tests/regtest_it.rs` — optional regtest `bitcoind` integration test gated on `BITCOIND_RPC_URL`.

## 3. Verification Commands & Outputs

Executed inside `tools/exposure-scanner/` with zero network access after dependency fetch (`rustc 1.95.0` / `cargo 1.95.0`, Apple M4 Pro):

- `cargo test`: **PASS** (`5 passed; 0 failed` in `tests/scanner_tests.rs`, `1 passed; 0 failed` in `tests/regtest_it.rs` skipped cleanly without `BITCOIND_RPC_URL`).
- `cargo clippy --all-targets -- -D warnings`: **PASS** (0 warnings, 0 errors).
- `cargo fmt -- --check`: **PASS**.

## 4. Key Design Decisions

- **Pure classification core**: `classify.rs` has zero I/O so all 7 exposure classes, risk tiers, and pre-activation P2MR mainnet flags are exhaustively unit-tested.
- **Privacy & key hygiene**: `contains_private_key_material` rejects `xprv`/`tprv`/`yprv`/`zprv`/`uprv`/`vprv` and WIF private keys before any backend call; descriptor parse errors and `descriptor_ref` (`"desc-0"`, `"desc-1"`, ...) never emit raw xpubs.
- **Default local RPC**: Bitcoin Core JSON-RPC is the default backend; Esplora requires explicit `--esplora-url` and always emits a stderr privacy warning.

## 5. Deviations / Open Questions

- None. All `design.md` §1–§4 requirements and `prd.md` R1–R6 acceptance criteria are implemented verbatim.

## 6. Review Notes

- Branch: `feat/rm-exposure-scanner` (branched from `main` at `7d97597`).
- Not merged; ready for review.

## 7. Next Steps

- Optional: run `BITCOIND_RPC_URL=... BITCOIND_RPC_COOKIE=... cargo test --test regtest_it` against a local regtest `bitcoind` node during review.
- After review and merge, C3a is ready for commercial pilot / holder self-assessment packaging.
