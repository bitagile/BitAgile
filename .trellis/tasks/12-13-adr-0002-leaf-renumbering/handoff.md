# Handoff: ADR 0002 & Spec 01 Draft v0.3.1 Update Plan — `(0xc8, 0xca)` Leaf Renumbering

## 1. Summary

Completed `12-13-adr-0002-leaf-renumbering`, drafting `docs/adr/0002-p2mr-leaf-version-renumbering.md` (`Status: Proposed`) and its companion section-by-section execution blueprint `docs/specs/01-v0.3.1-renumbering-plan.md` to eliminate the Tapleaf `0xc2` collision with Bitcoin Inquisition PR #119 (`BIN-2026-0441-000`, BIP-440/441 Script Restoration).

## 2. Deliverables & Paths

Strictly scoped to `docs/adr/0002-*`, `docs/specs/01-v0.3.1-*`, and `.trellis/tasks/12-13-adr-0002-leaf-renumbering/**` (100% disjoint from all open PRs and sibling branches):

- `docs/adr/0002-p2mr-leaf-version-renumbering.md` — evaluates Options `(a)` keep `(0xc2, 0xc4)`, `(b)` renumber to `(0xc8, 0xca)` (recommended), `(c)` renumber to `(0xe0, 0xe2)`, and `(d)` single `0xc8` leaf, plus `KeyGen` domain-tag decoupling (`Sub-option K1` logical `suite_family_id` vs. `Sub-option K2` wire `leaf_version`).
- `docs/specs/01-v0.3.1-renumbering-plan.md` — exact file-by-file and section-by-section update checklist across `Specs 00–04`, `bip-suite-lifecycle.mediawiki`, `agile-primitives`, `agile-p2mr-wallet`, `bitagile-ffi`, `inquisition/`, and golden test vectors.
- `.trellis/tasks/12-13-adr-0002-leaf-renumbering/{task.json, prd.md, design.md, implement.md, implement.jsonl, check.jsonl, handoff.md}`.

## 3. Verification Commands & Outputs

- Verified exact alignment with `Spec 01` Draft v0.3.0 (§1, §2, §3.1–§3.3), `ADR 0001` governance rules, Track R3 (`research/inquisition/report.md` §5.1), and Sprint 4′ `(0xc8, 0xca)` empirical parity (`137 B / 3,844 B / 7,998 B` witness sizes, `465 / 4,220 / 8,374 WU`, `10 / 15 / 60 VCU`).

## 4. Key Design Decisions

- **Preserved ADR 0001 Governance Precedent**: Left `docs/specs/01-bip-agile-p2mr-and-hd-wallet.md` at v0.3.0 until the project owner approves `ADR 0002` (selecting `(0xc8, 0xca)` vs. `(0xe0, 0xe2)` and `K1` vs. `K2`), preventing premature churn across open Sprint 4′ PRs (#35–#38).
- **Identified & Solved `Spec 01` §3.2 Keygen Coupling**: Flagged that feeding wire `leaf_version` into `SHAKE256("BitAgile-KeyGen-v1" || ...)` couples derived `(pk, sk)` keys to script version numbers, recommending `Sub-option K1` (`suite_family_id` `0x01`/`0x02`) so future wire renumberings never alter derived keys.

## 5. Acceptance Criteria Checklist (`prd.md`)

- [x] `docs/adr/0002-p2mr-leaf-version-renumbering.md` evaluates all four leaf-numbering options and `KeyGen` domain decoupling with Sprint 4′ empirical parity evidence.
- [x] `docs/specs/01-v0.3.1-renumbering-plan.md` specifies complete normative and code migration steps gated on owner acceptance.

## 6. Review Notes

- Branch: `docs/adr-0002-leaf-renumbering-spec01-v031` (based directly on `main` `7d97597`).

## 7. Next Steps

- Upon project-owner approval of `ADR 0002` (and merge of Sprint 4′ PRs #35–#38), execute `spec/v0.3.1-leaf-renumber-0xc8-0xca` following `docs/specs/01-v0.3.1-renumbering-plan.md`.
