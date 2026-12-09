# R2 checklist (part A): README, Spec 00, Spec 01

| Item | File and section |
| :--- | :--- |
| R1 (translation) | `README.md` (whole file); `docs/specs/00-architecture-overview.md` (whole file); `docs/specs/01-bip-agile-p2mr-and-hd-wallet.md` (whole file) |
| R2.1 Forkless framing | `README.md` title and intro, "Design Goals" item 2; Spec 00 §2 "Design Invariants" (I3 "Fork-Free Forward Extensibility after Activation") and §2.1 "What Requires Consensus Changes"; Spec 01 §1 (profile statement, pre-activation warning) and §2.1 (`0xc6` leaf wording) |
| R2.2 I4 exception | Spec 00 §2 "Design Invariants" (I4 exception and rationale, BIP-361/Hourglass, reference to Spec 02 §3); `README.md` "Design Goals" item 3 (qualified non-confiscation claim) |
| R2.4 BIP-360 compatibility | Spec 01 §1 "Witness v2 `P2MR` Outputs and Witness Structure" (profile statement), §1.1, §1.2 (`TapLeaf` tag, `TapBranch`, `c[0] = leaf_version \| 0x01`, `m >= 1` rule); Spec 01 §2 registry (reserved leaf versions succeed per BIP-360) |
| R2.5 Deterministic keygen | Spec 01 §3.2 "Domain-Separated Seed Derivation and Standardized Keygen" (ML-DSA `KeyGen_internal(ξ)`, SLH-DSA seed order, FN-DSA `[PENDING FIPS 206 FINAL]`, SHRINCS/SHRIMPS) |
| R2.6 Tree layout | Spec 01 §3.3 "Default Tree Layout" (three-leaf and extended four-leaf diagrams, depth and control-block table) |
| R2.8 Size claims (these files) | Spec 01 §2 registry (Blockstream footnotes `[^shrincs]` and `[^shrimps]`, "FIPS 206 draft", `0xc6` `<= 150 B` tagged `[UNMEASURED — Phase 1]`); Spec 01 §4 rule 4 (5,777 B cited); Spec 00 §1 (FIPS-sourced sizes) |
| R2.9 Prior art | Spec 00 §4 "Prior Art and Relationship" and §7 "References" |
| Terminology glossary | Spec 00 §6 "Terminology" |
