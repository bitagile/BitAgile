# Handoff: Credibility Plan Workstream W3 — Written Threat Model & External Security Review Scope

## 1. Summary

Completed `12-13-w3-threat-model-and-audit-scope` (`docs/credibility-plan.md` Workstream **W3**, Milestone **M4 → M5**), authoring the formal threat model (`docs/security/threat-model.md`) and the external cryptographic/consensus security audit engagement package (`docs/security/audit-scope.md`).

## 2. Deliverables & Paths

Strictly scoped to `docs/security/**` and `.trellis/tasks/12-13-w3-threat-model-and-audit-scope/**` (100% disjoint from all open PRs and sibling branches):

- `docs/security/threat-model.md` — defines trust boundaries `TB-1..TB-5`, threat actors `A1..A5`, security invariants `I1..I6`, STRIDE matrix `T-01..T-14` mapped to automated Rust & ASan/UBSan tests, and five honest pre-mainnet residual risk items.
- `docs/security/audit-scope.md` — defines in-scope vs. out-of-scope inventory (`0xc6` / `research/stark-spike` excluded per ADR 0001), priority auditor review questions `RQ-1..RQ-10`, reproducible offline build/test/ASan commands, severity rubric, and unredacted report publication rules.
- `.trellis/tasks/12-13-w3-threat-model-and-audit-scope/{task.json, prd.md, design.md, implement.md, implement.jsonl, check.jsonl, handoff.md}`.

## 3. Verification Commands & Outputs

- Cross-checked all spec section citations (`Spec 00..04` v0.3.0, `ADR 0001`, `SECURITY.md`, `docs/credibility-plan.md`), FFI bounds (`65,536 B` slice cap, `16,384 B` agile witness cap, `80,000 VCU` block cap), and zero normative `0xc6` claims.

## 4. Key Design Decisions

- **Honest Residual-Risk Disclosure**: Explicitly documents the `S2` exposed-key freeze exception (`Spec 02 §3.4`), `[TBD]` Commit-Delay-Reveal parameters, pure-Rust `fips204`/`fips205` signing side-channel audit need, `device_slot_id` birthday bound (`~k^2 / 2048`), and `SLH-DSA-SHA2-128s` baseline `x86_64` `VCU` calibration so external reviewers focus immediately on the highest-leverage boundaries.

## 5. Acceptance Criteria Checklist (`prd.md`)

- [x] `docs/security/threat-model.md` covers trust boundaries, actors, invariants, STRIDE matrix with test citations, and residual risks.
- [x] `docs/security/audit-scope.md` covers module scope, `RQ-1..RQ-10`, reproducible commands, severity rubric, and M5 publication pledge.

## 6. Review Notes

- Branch: `docs/w3-threat-model-and-audit-scope` (based directly on `main` `7d97597`).

## 7. Next Steps

- Share `docs/security/{threat-model.md, audit-scope.md}` when scoping external cryptographic review firms and grant applications (`docs/credibility-plan.md` W3 & W7).
