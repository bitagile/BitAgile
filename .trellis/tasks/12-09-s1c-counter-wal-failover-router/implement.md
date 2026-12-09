# Implementation Plan: Sprint 1C — `counter_store` & `failover_router`

## Prerequisite Check

- Confirm `12-09-s1a-agile-primitives` and `12-09-s1b-p2mr-hd-tree` are completed and passing tests.

## Ordered Implementation Checklist

1. Add `tracing`, `serde`, `serde_json`, and `tempfile` (dev-dependency) to `crates/agile-p2mr-wallet/Cargo.toml`.
2. Implement `src/counter_store.rs` (`AtomicCounterStore` with advisory lockfile / mutex, HMAC-SHA256 record integrity, temp-file `sync_all()` + `rename()` + dir sync, `CounterLease`, and taint-on-tamper/rollback detection).
3. Implement `src/failover_router.rs` (`SuiteHealthPolicy`, `FailoverSelector` minimum-vbyte greedy leaf picker, `S1` drain-only output inspector, 2D `VCU` accumulator, and `verify_agile_transaction`).
4. Implement the 4-epoch crisis failover & counter-rollback integration test suite (`crates/agile-p2mr-wallet/tests/crisis_failover.rs`) and deterministic golden vector generator/verifier (`tests/vectors/sprint1_p2mr_vectors.json`).

## Validation Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --nocapture
```
