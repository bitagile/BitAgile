# Technical Design: ADR 0002 — Leaf Version Renumbering & Keygen Domain Decoupling

- Preserves `ADR 0001` two-phase governance: commit the evidence-backed ADR (`Proposed`) and exact migration specification without prematurely mutating `Spec 01` v0.3.0 before project-owner sign-off.
- Highlights the subtle coupling in `Spec 01` §3.2 (`SHAKE256("BitAgile-KeyGen-v1" || suite_id || alg_tag || leaf_entropy_32)`) and recommends decoupling logical `suite_family_id` (`0x01` lattice, `0x02` hash) from wire `leaf_version` (`0xc8`, `0xca`).
