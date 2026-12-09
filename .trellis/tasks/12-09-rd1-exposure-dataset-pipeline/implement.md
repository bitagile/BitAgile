# Implement: D1

1. **Prerequisite.** Track M has `review.md` = PASS. If it doesn't, stop.
2. **Workspace refactor.**
   - Create `tools/Cargo.toml` as a workspace, and add the `exposure-core` crate.
   - Move the classification code and its types from the scanner into `exposure-core`, then remove the scanner's own `[workspace]` table.
   - Checkpoint: every scanner test passes without changes to its assertions.
3. **Schema first.** Write `dataset.v1.schema.json` and the `dataset.rs` types, following design §4. Add a deterministic-serialization test: serialize the same value twice and check the bytes are identical.
4. **Snapshot parser.**
   - On regtest, create a small set of UTXOs and run `dumptxoutset`, then commit the small snapshot fixture under `tools/exposure-pipeline/tests/fixtures/`.
   - Parse it and check the result against `scantxoutset`.
   - Record which Core version the parser supports.
5. **spkset + history.** Implement them with resumable checkpoints. Unit-test them on a fixture chain.
6. **Classify + aggregate.** Write the aggregation, its buckets, and the Satoshi-era category. Write unit tests with hand-computed expected totals.
7. **Validation (R4).** Implement it, then add a test that injects a mismatch and checks that the run aborts without writing a dataset.
8. **Regtest end-to-end.**
   - The test builds one case of each class on regtest; see PRD R7.
   - It runs the pipeline twice and checks that the datasets are byte-identical.
   - It is gated on `BITCOIND_RPC_URL`.
9. **Methodology.** Write `data/exposure/METHODOLOGY.md`, covering every item in R6.
10. **Signet run (optional).** If a signet node is available, run the pipeline and record runtime and resources as evidence for R8. Don't commit signet datasets under `data/exposure/`; record them in the handoff only.
11. **Handoff.** Write `handoff.md`. It must include the exact mainnet command for the owner, the prerequisites (unpruned node, disk, RAM), and the expected runtime. Then stop.

## Validation commands (put them in the handoff, with exit codes)

```bash
cd tools && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
cd tools && BITCOIND_RPC_URL=... cargo test -p exposure-pipeline --test regtest_e2e -- --nocapture   # if regtest available
git status --short
```

## Rules

- No commits and no pushes.
- Only the allowed paths.
- No per-address output anywhere under `data/`.
- Never run against mainnet with someone else's node credentials.
