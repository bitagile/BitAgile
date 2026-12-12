# Implementation Plan: Sprint 4′D (`12-13-s4d-vectors-and-delving-post`)

1. **Freeze Repro Vectors & Conformance Test**:
   - Export and validate `tests/vectors/signet_three_break_repro.json` from `s4b` / `s4c` rehearsal outputs.
   - Add `crates/agile-p2mr-wallet/tests/signet_three_break_vectors.rs` verifying every positive spend and negative rejection (`InvalidS1DrainOutput`, `SuiteDisabled`, `bad-blk-vcu`) across `(0xc2, 0xc4)` and `(0xc8, 0xca)`.
2. **Draft Delving Bitcoin Reproducible Post**:
   - Write `docs/outreach/delving-signet-demo-post.md` cross-checked against `docs/outreach/delving-design-note.md` and `results/sprint4_chaos_benchmark.json`.
3. **Draft Bilingual Mining-Pool Briefings**:
   - Write `docs/outreach/mining-pool-briefing.en.md` and maintained Chinese translation `docs/outreach/mining-pool-briefing.zh.md` validating 1-to-1 figure parity.
4. **Verification & Handoff**:
   - Run `cargo test --workspace --offline`, audit zero normative `0xc6` claims or untagged estimates, and write 7-section `.trellis/tasks/12-13-s4d-vectors-and-delving-post/handoff.md`.
