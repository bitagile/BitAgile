# R2 checklist (part B: Specs 02, 03, 04)

- R1 (Spec 02): `docs/specs/02-lifecycle-circuit-breaker.md` — whole file translated, status Draft v0.2.0
- R1 (Spec 03): `docs/specs/03-stark-crypto-vm.md` — whole file translated, status Draft v0.2.0
- R1 (Spec 04): `docs/specs/04-mvp-engineering-spec.md` — whole file translated, status Draft v0.2.0; Rust code block unchanged
- R2.1 (Spec 02): §2.3 "Consensus requirements per transition" (new table of what each transition requires)
- R2.1 (Spec 03): §1 "Design rationale: one activation fork, then algorithms as circuits" (what does / does not need a fork)
- R2.1 (Spec 04): §1.1 items 3 and 4 (post-activation property; lifecycle transitions as consensus-rule changes on Regtest)
- R2.2 (Spec 02): §1 "Motivation" (unqualified "never confiscate" removed, points to §3.4) and §3.4 "Exception to Invariant I4: Outputs Without a Rescue Path" (rationale, Spec 00 I4 cross-ref, BIP-361 / Hourglass note)
- R2.3 (Spec 02): §4 "Two-dimensional VCU and witness-weight DoS model" (1 VCU = 5 µs, recomputed table, arithmetic check, amortized N-input cost, Seed-Lifting 1.8 s open question)
- R2.7 (Spec 03): §2.3 "Verifier Architecture (Open — decided in Phase 1)" (options a/b, tradeoff table, ADR 0001 reference) and §3 "Algorithm-as-AIR plugin process" (vk_hash derivation depends on §2.3)
- R2.8 (Spec 03): §2.1 (64 KB adequacy tagged), §2.4 "Seed-Lifting proofs and the proof-size cap" (1.7 MB, ~26x), §4.1 / §4.2 (28–38 KB, 950–1,200 B, 68%, 45 KB, 22.5 B tagged; Schnorr comparison rewritten as hypothesis), §5 (4 MB tagged)
- Seed-Lifting prior art (Spec 02): §3.3 "Prior art" (2023 paper, April 2026 bitcoin-dev PoC with reported figures, BIP-361 rescue rationale)
- Spec 04 consistency — timeline: header "Target timeline" (funded team of 3–4; solo = phase ordering)
- Spec 04 consistency — FN-DSA: §1.1 item 2 ("FIPS 206 (draft)", pinned implementation per Spec 01 §3.2)
- Spec 04 consistency — Sprint 1: §4 Sprint 1 row (BIP-360 TapLeaf tag, parity bit = 1, seed-based keygen) and §2 module comments for `hd_derivation.rs` / `p2mr_tree.rs`
- Spec 04 consistency — Sprint 2: §4 Sprint 2 row (4 MB / 5 ms / >= 60% as targets subject to Phase 1 go/no-go)
