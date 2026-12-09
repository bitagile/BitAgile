# Implementation Plan: Sprint 1 Parent Integration

## Ordered Execution Sequence

1. Complete and archive child task `12-09-s1a-agile-primitives` (`Cargo.toml` + `crates/agile-primitives`).
2. Complete and archive child task `12-09-s1b-p2mr-hd-tree` (`hd_derivation.rs` + `p2mr_tree.rs` in `crates/agile-p2mr-wallet`).
3. Complete and archive child task `12-09-s1c-counter-wal-failover-router` (`counter_store.rs` + `failover_router.rs` + end-to-end `S0 -> S1 -> S2` integration tests in `crates/agile-p2mr-wallet` and `tests/vectors/`).
4. Run full-workspace cross-crate verification and export Sprint 1 golden JSON test vectors under `tests/vectors/sprint1_p2mr_vectors.json`.

## Validation Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --nocapture
```

## Risky Boundaries & Rollback Points

- **Deterministic PQC Keygen Across Runs**: Ensure `FN-DSA-512`, `ML-DSA-44`, and `SLH-DSA` key generation consumes only the domain-separated `SHAKE256` stream rather than OS entropy.
- **Atomic Counter Persistence on macOS/POSIX**: Verify `File::sync_all()` + `std::fs::rename` + parent directory `sync_all()` behavior under simulated crash/rollback unit tests using `tempfile::TempDir`.

## Pre-Start Checklist

- Review and confirm PQC backend crate choice (`pure-Rust` crates vs `oqs` C bindings) before running `task.py start` on `12-09-s1a-agile-primitives`.
