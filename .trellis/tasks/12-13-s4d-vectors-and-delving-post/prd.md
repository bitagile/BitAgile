# PRD: Sprint 4′D — Signet Three-Break Vector Bundle, Delving Walkthrough Post & Bilingual Mining Briefings

## Goal & User Value

Complete the public evidence and communication deliverables of **Sprint 4′** (`docs/roadmap.md` §3, `docs/credibility-plan.md` W2/W5/M4, and `docs/influence-plan.md` §4–§5) so external Bitcoin protocol contributors, wallet developers, and mining-pool operators can independently verify every measurement, transaction, and trade-off of the three-break Signet failover rehearsal.

**Strict Governance Rule**: All outreach files are drafted in-repo for **project-owner review only**. No external forum post, mailing-list email, or outreach message is sent automatically.

## Allowed Paths

- `tests/vectors/signet_three_break_repro.json`
- `crates/agile-p2mr-wallet/tests/signet_three_break_vectors.rs`
- `docs/outreach/delving-signet-demo-post.md`
- `docs/outreach/mining-pool-briefing.en.md`
- `docs/outreach/mining-pool-briefing.zh.md`
- `.trellis/tasks/12-13-s4d-vectors-and-delving-post/handoff.md`

## Functional Requirements

1. **Cross-Implementation Signet Repro Vectors (`tests/vectors/signet_three_break_repro.json` + Rust Conformance Test)**:
   - Schema-versioned JSON vector set capturing the complete 4-epoch rehearsal across both `(0xc2, 0xc4)` default and `(0xc8, 0xca)` BIP-441-compatible leaf profiles:
     - Public key commitments, `TapLeaf`/`TapBranch` hashes, `tb1z...` address, raw spending transactions, BIP-341/342 Tapscript `sigHash` values, full `0xc0`/`0xc2`/`0xc4` witness stacks, expected `VCU` counts, negative rejection cases (`InvalidS1DrainOutput`, `SuiteDisabled`, `bad-blk-vcu`), git commit SHA, and `libbitagile_verify.a` SHA-256 (zero secret keys or mnemonics).
   - Verified automatically in `crates/agile-p2mr-wallet/tests/signet_three_break_vectors.rs` via `cargo test`.
2. **Delving Bitcoin Reproducible Walkthrough Draft (`docs/outreach/delving-signet-demo-post.md`)**:
   - Neutral, evidence-first technical post following the tone of `docs/outreach/delving-design-note.md` and `docs/credibility-plan.md` §2:
     - Exact one-command reproduction instructions (`scripts/reproduce_signet_demo.sh`), measured witness sizes / `vB` / `WU` vs `VCU` block throughput tables from `s4b`, transparent statement of ADR 0001 (`0xc6` dropped) and the exposed-key `S2` freeze exception, Tapleaf `0xc2` vs `(0xc8, 0xca)` co-deployment note for Inquisition PR #119, and explicit credit to BIP-360, BIP-361, and `jeanpablojp`'s regtest work.
3. **Bilingual Informational Mining-Pool Briefings (`docs/outreach/mining-pool-briefing.{en,zh}.md`)**:
   - Aligned with `docs/influence-plan.md` §4 & §7: English authoritative text + maintained Chinese translation explaining long- vs short-exposure quantum risk, `WU` + `80,000 VCU` block validation bounds (`<= 400 ms` worst-case block verification time), fee/weight economics of post-quantum witnesses, and what Heretical / BIP-9 signalling means — strictly informational (never lobbying pools to signal prior to community review).

## Acceptance Criteria

1. `cargo test -p agile-p2mr-wallet --test signet_three_break_vectors --offline` exits `0`, verifying 100% of positive and negative cases in `tests/vectors/signet_three_break_repro.json` with zero secret material present in the JSON file.
2. Every numerical figure in `docs/outreach/delving-signet-demo-post.md` and `mining-pool-briefing.{en,zh}.md` matches `results/sprint4_chaos_benchmark.json` and `Spec 02` / `Spec 04` v0.3.0 verbatim, with zero normative `0xc6` claims and explicit tags on any unmeasured estimates.
3. Both English and Chinese mining-pool briefings carry an explicit top banner noting *"Draft for project-owner review — informational only (opens after M3 community review)"*.
