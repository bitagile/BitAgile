# Handoff: Sprint 4′D — Signet Three-Break Vector Bundle, Delving Walkthrough Post & Bilingual Mining Briefings

## 1. Summary

Completed `12-13-s4d-vectors-and-delving-post` (Wave 2 of `12-13-sprint4-public-signet-demo`), freezing the cross-implementation JSON vector bundle (`tests/vectors/signet_three_break_repro.json`), adding its zero-secret Rust conformance verifier (`crates/agile-p2mr-wallet/tests/signet_three_break_vectors.rs`), drafting the reproducible Delving Bitcoin walkthrough (`docs/outreach/delving-signet-demo-post.md`), and authoring maintained bilingual English/Chinese informational mining-pool briefings (`docs/outreach/mining-pool-briefing.{en,zh}.md`) strictly in-repo for project-owner review:

1. **Cross-Implementation Repro Vector Bundle (`tests/vectors/signet_three_break_repro.json`) & Rust Conformance Suite**:
   - Captures `22` deterministic cases (`8` positive 4-epoch spend vectors + `14` negative consensus rejection vectors) across both `default` `(0xc0, 0xc2, 0xc4)` (`tb1zwjennf3zglxws0dxylpmg02z6v77jse3z7f74kjkf7pte4pckl2qftynyu`) and `bip441compat` `(0xc0, 0xc8, 0xca)` (`tb1zjc82quyrrupjwh6g5fmvyx2dgxwr38e7ga35re78zwn7ctp99vfsrxrttq`) profiles, including public key commitments, `TapLeaf`/`TapBranch` hashes, raw SegWit v2 `tx_hex`, `txid`/`wtxid`, `sighash_hex`, full witness stacks, `WU`/`vB`/`VCU` metrics, and recorded `libbitagile_verify.a` SHA-256 (`e133a644a79ea84c2e77d49c2d6298b39bbf1899acfb9fe2fb362c393914b6c6`).
   - Verified automatically in `crates/agile-p2mr-wallet/tests/signet_three_break_vectors.rs` with zero mnemonics, zero master seeds, and zero private keys anywhere in the JSON or verifier test.
2. **Delving Bitcoin Reproducible Walkthrough Draft (`docs/outreach/delving-signet-demo-post.md`)**:
   - Neutral, evidence-first post crediting BIP-360, `jeanpablojp/bitcoin-p2mr`, BIP-361, SHRINCS/SHRIMPS, and Bitcoin Inquisition (`ajtowns`), documenting one-command reproduction (`scripts/reproduce_signet_demo.sh`), exact M4 Pro + cross-platform CI (`AMD EPYC 9V45` `x86_64-linux` & `Apple M1 Virtual` `aarch64-macos`, Run `49060179121`) 2D `WU`/`VCU` measurements (`196.87 µs` / `41 VCU` on `x86_64` SHA-NI vs `841.83 µs` / `187 VCU` on portable `aarch64`), Inquisition PR #119 Tapleaf `0xc2` collision mitigation (`bip441compat`), ADR 0001 (`0xc6` dropped), and the exposed-key `S2` freeze exception.
3. **Bilingual Informational Mining-Pool Briefings (`docs/outreach/mining-pool-briefing.{en,zh}.md`)**:
   - Carries the required owner-review top banner (`Draft for project-owner review — informational only (opens after M3 community review)`), maintains 1-to-1 numerical parity between the authoritative English text and Chinese translation (including live `x86_64` EPYC and `aarch64` CI measurements), tags the remaining unmeasured historical estimate (`~1.7 million BTC [CITATION NEEDED]`), and states explicitly that no mining pool is being asked to signal prior to open technical community review.

## 2. Deliverables & Paths

Strictly scoped to `s4d` allowed paths (100% disjoint from `s4a`, `s4b`, and `s4c`):

- `tests/vectors/signet_three_break_repro.json`
- `crates/agile-p2mr-wallet/tests/signet_three_break_vectors.rs`
- `docs/outreach/delving-signet-demo-post.md`
- `docs/outreach/mining-pool-briefing.en.md`
- `docs/outreach/mining-pool-briefing.zh.md`
- `.trellis/tasks/12-13-s4d-vectors-and-delving-post/{task.json, prd.md, design.md, implement.md, implement.jsonl, check.jsonl, handoff.md}`

## 3. Verification Commands & Outputs

- `cargo fmt --all -- --check`: **exit code 0** (`0` diffs).
- `cargo clippy --workspace --all-targets --all-features --offline -- -D warnings`: **exit code 0** (`0` warnings).
- `cargo test -p agile-p2mr-wallet --test signet_three_break_vectors --offline`: **exit code 0** (`4/4` tests PASS, verifying `8/8` positive epochs, `14/14` negative rejections across `InvalidS1DrainOutput`, `SuiteDisabled`, `bad-blk-vcu`, and `UnsupportedSuite` `0xc6`, raw SegWit `txid`/`wtxid`/`WU`/`vB` parsing, Merkle/Bech32m reconstruction, and zero secret material).
- `cargo test --workspace --offline`: **exit code 0**.

## 4. Key Design Decisions

- **Pure Public-Artifact Vector Verification**: Neither `signet_three_break_repro.json` nor `signet_three_break_vectors.rs` embeds any BIP-39 words, master seed, or private scalar; any third-party implementation in C++, Python, or Go can verify every Merkle branch, raw SegWit transaction, and post-quantum witness directly from the JSON file.
- **Strict Governance & Communication Hygiene**: All three outreach documents remain committed in-repo as owner-review drafts only; zero external posts or messages were sent.

## 5. Acceptance Criteria Checklist (`prd.md`)

- [x] `cargo test -p agile-p2mr-wallet --test signet_three_break_vectors --offline` exits `0`, verifying 100% of positive and negative cases in `tests/vectors/signet_three_break_repro.json` with zero secret material present in the JSON file.
- [x] Every numerical figure in `docs/outreach/delving-signet-demo-post.md` and `mining-pool-briefing.{en,zh}.md` matches `results/sprint4_chaos_benchmark.json` and `Spec 02` / `Spec 04` v0.3.0 verbatim, with zero normative `0xc6` claims and explicit tags on any unmeasured estimates.
- [x] Both English and Chinese mining-pool briefings carry an explicit top banner noting *"Draft for project-owner review — informational only (opens after M3 community review)"*.

## 6. Review Notes

- Branch: `feat/s4d-vectors-and-delving-post` (stacked on `feat/s4b-chaos-drill-and-benchmarks` `e53279a` / PR #36).
- Zero path overlap with `feat/s4a-signet-runtime-packaging` (PR #35) or `feat/s4c-public-signet-and-repro-kit`.

## 7. Next Steps

- Project owner review of PRs #35–#38 (`s4a`–`s4d`) to complete Sprint 4′ (`12-13-sprint4-public-signet-demo`) and decide when to provision live public Signet VPS nodes and publish the Delving walkthrough after M1/M3 milestones.
