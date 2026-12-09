# Adoption-oriented MVP roadmap (Revision 1) — parent

## Goal

Deliver the adoption components defined in `docs/roadmap.md` (Revision 1) so that the MVP serves as evidence that pushes activation forward, and so that every component stays useful if another component is rejected or absorbed elsewhere.

## Source of truth

`docs/roadmap.md` holds the components (C1–C5), the phase plan, the gates, and the risks. This parent task owns the four children below and checks integration across them.

## Children

| Child | Component | Depends on |
| :--- | :--- | :--- |
| `12-09-rl-lifecycle-bip-draft` | C2 | — |
| `12-09-rm-exposure-scanner-cli` | C3a | — |
| `12-09-r3-inquisition-research` | C4 | — |
| `12-09-r3-inquisition-deployment` | C4 | `r3-inquisition-research` reviewed PASS; Sprint 1 s1a–s1d reviewed PASS |
| `12-09-rd1-exposure-dataset-pipeline` | Influence flagship (dashboard data) | `rm-exposure-scanner-cli` reviewed PASS |
| `12-09-rd2-exposure-dashboard-site` | Influence flagship (dashboard site) | — (uses a synthetic fixture until D1 data exists) |

Related, but owned elsewhere: `12-09-s1d-bip360-conformance` (C1, under the Sprint 1 parent) and `12-09-p1-stark-feasibility-spike` (C5).

## Cross-track acceptance criteria

- [ ] Every child reaches `review.md: PASS` (Claude review).
- [ ] Terminology, state names, and section references in the lifecycle BIP draft match Spec 02 v0.2.0. Wherever the draft intentionally differs, it explains why in a "Differences from Spec 02" section.
- [ ] The exposure scanner's classification rules match the threat model in Spec 00 §5 (long-exposure vs short-exposure).
- [ ] The Inquisition deployment plan reuses the C1 crates through the FFI. No second implementation of the consensus rules exists.
- [ ] `docs/roadmap.md` §6 task map is updated whenever children are added or re-scoped.

## Out of scope

- Phase 1 (C5) and Sprint 1 s1a–s1c, which are tracked in their own tasks.
- Posting anything externally. The project owner decides that at each gate.
