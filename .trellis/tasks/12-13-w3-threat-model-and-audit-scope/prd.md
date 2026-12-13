# PRD: Credibility Plan Workstream W3 — Written Threat Model & External Security Review Scope

## Goal & User Value

Deliver the written threat model (`docs/security/threat-model.md`) and external cryptographic/consensus audit engagement scope (`docs/security/audit-scope.md`) required by `docs/credibility-plan.md` §3 (Workstream **W3**) and §4 (Milestone **M4 — Public demo: Security review scoped** → **M5 — Review complete**).

## Allowed Paths

- `docs/security/threat-model.md`
- `docs/security/audit-scope.md`
- `.trellis/tasks/12-13-w3-threat-model-and-audit-scope/**`

## Acceptance Criteria

1. `docs/security/threat-model.md` explicitly defines trust boundaries (`TB-1..TB-5`), adversary profiles (`A1..A5`), protocol/FFI invariants (`I1..I6`), STRIDE threat matrix (`T-01..T-14`) mapped to automated tests, and honest residual risks (exposed-key `S2` freeze exception, PQC side-channel posture, `device_slot_id` collision open issue, and `SLH-DSA-SHA2-128s` baseline `x86_64` `VCU` calibration).
2. `docs/security/audit-scope.md` specifies exact in-scope vs. out-of-scope modules (`0xc6` / `research/stark-spike` excluded per ADR 0001), 10 concrete auditor review questions (`RQ-1..RQ-10`), reproducible offline verification commands, severity rubric, and unredacted report publication commitment.
