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

- **Deterministic PQC Keygen Across Runs**: Ensure `ML-DSA-44` and `SLH-DSA-SHA2-128s` key generation takes its seeds only from the domain-separated `SHAKE256` stream, via each algorithm's standardized seed-based keygen (Spec 01 §3.2 v0.2.0), never from OS entropy. Schnorr uses `leaf_entropy_32` directly.
- **Atomic Counter Persistence on macOS/POSIX**: Verify `File::sync_all()` + `std::fs::rename` + parent directory `sync_all()` behavior under simulated crash/rollback unit tests using `tempfile::TempDir`.

## Pre-Start Checklist

- Review and confirm PQC backend crate choice (`pure-Rust` crates vs `oqs` C bindings) before running `task.py start` on `12-09-s1a-agile-primitives`.


## Gemini handoff and Claude review (added 2026-12-09)

- Children run in order: s1a, then s1b, then s1c and s1d (in parallel; their files don't overlap). s1d was added by Roadmap R1 (`docs/roadmap.md`). Each child starts only after Claude has written `review.md` with `PASS` for the previous child.
- In the Gemini session, run `python3 ./.trellis/scripts/task.py start .trellis/tasks/<child>`, implement, then write `<child>/handoff.md` with the 7 sections defined in `.trellis/tasks/12-09-p1-stark-feasibility-spike/design.md` §6. Stop there and do not commit.
- Claude reviews the handoff against the child's PRD acceptance criteria. Claude re-runs `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`, then writes `<child>/review.md`.
- Specs are at v0.2.0 (Phase 0 complete), so Sprint 1 no longer waits on Phase 0. It is independent of Phase 1.
