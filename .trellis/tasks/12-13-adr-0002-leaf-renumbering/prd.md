# PRD: ADR 0002 & Spec 01 v0.3.1 Update Plan — Post-Quantum `P2MR` Leaf Version Renumbering (`0xc8, 0xca`)

## Goal & User Value

Evaluate and specify permanent renumbering of BitAgile's post-quantum `P2MR` leaf versions from `(0xc2, 0xc4)` to `(0xc8, 0xca)` so BitAgile never collides with **BIP-440/441 Script Restoration (`Tapleaf 0xc2`, Bitcoin Inquisition PR #119)** and allows future `P2MR` trees to combine BIP-441 covenant/vault leaves (`0xc2`) with BitAgile post-quantum fallback leaves (`0xc8`, `0xca`).

## Allowed Paths

- `docs/adr/0002-p2mr-leaf-version-renumbering.md`
- `docs/specs/01-v0.3.1-renumbering-plan.md`
- `.trellis/tasks/12-13-adr-0002-leaf-renumbering/**`

## Acceptance Criteria

1. `docs/adr/0002-p2mr-leaf-version-renumbering.md` follows `ADR 0001` structure and governance rules (`Status: Proposed`, owner decides normative spec mutation), comparing `(0xc2, 0xc4)`, `(0xc8, 0xca)`, `(0xe0, 0xe2)`, and single-leaf `alg_tag`-only options, plus analyzing `Spec 01` §3.2 `SHAKE256` keygen decoupling (`Sub-option K1` vs `K2`).
2. `docs/specs/01-v0.3.1-renumbering-plan.md` itemizes every normative section across `Specs 00–04`, `bip-suite-lifecycle.mediawiki`, `crates/*`, `inquisition/*`, and `tests/vectors/*` required once the owner accepts `ADR 0002`.
