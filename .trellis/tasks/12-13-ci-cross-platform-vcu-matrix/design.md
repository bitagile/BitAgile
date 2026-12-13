# Technical Design: Cross-Platform Consensus & VCU Calibration CI

- Prefetches crates once via `cargo fetch --locked` and runs all downstream `cargo clippy`, `cargo test`, `verify_asan_ubsan.sh`, and `bitagile-demo-cli` invocations strictly with `--locked --offline`.
- Uses integer ceiling division (`ceil_div(ns, 5000)`) in `scripts/ci_verify_vcu_and_vectors.py` so `VCU` recommendations (`1 VCU = 5 µs = 5,000 ns`) never suffer floating-point rounding drift.
- Separates build-path remapping (`--remap-path-prefix` + `ZERO_AR_DATE=1` + `SOURCE_DATE_EPOCH`) in a dedicated Linux reproducibility job verifying identical `libbitagile_verify.a` SHA-256 across independent target directories.
