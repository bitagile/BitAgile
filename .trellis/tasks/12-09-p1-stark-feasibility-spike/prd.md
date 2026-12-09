# Phase 1: STARK feasibility spike (go/no-go gate for 0xc6)

## Goal

Decide from real measurements whether the `0xc6` `SUITE_STARK_VM` design (Spec 03) and the Seed-Lifting rescue (Spec 02 §3) are viable. The spike produces numbers, a verifier-architecture decision, and a go/no-go recommendation. It does not produce production code.

## Background

- Spec 03 claims: proofs ≤ 64 KB; ≤ 5 ms verification; ≤ 4 MB verifier memory; ≥ 60% witness savings at 16 inputs; ~150 B/input amortized; 22.5 B/input with block folding. None of these have been measured.
- The Seed-Lifting relation requires PBKDF2-HMAC-SHA512 (2048 iterations) + HMAC-SHA512 derivation + a secp256k1 scalar multiplication, all as non-native arithmetic in a 31-bit field. Whether the proof fits under 64 KB, and how long proving takes, is the project's single largest technical risk.
- A "universal fixed verifier" that checks arbitrary AIRs is only possible if the circuit's rules reach the verifier as data (a zkVM program hash) or every circuit uses one fixed shape. That decision hasn't been made.

## Requirements

- R1 **Benchmark A — single PQ signature verification in a circuit.** Use ML-DSA-44 (decided; see `design.md` D1). Report proof size, prover time, verifier time, and peak verifier memory.
- R2 **Benchmark B — batch of 16.** The same signature scheme, 16 verifications in one proof. Report the same metrics, and witness bytes per input compared with native `0xc2` witnesses.
- R3 **Benchmark C — Seed-Lifting relation.** Prove the full relation from Spec 02 §3.2, or a documented scaled-down version that extrapolates from measured parts (e.g. N PBKDF2 iterations + 1 scalar multiplication). Report the same metrics.
- R4 **Verifier architecture decision.** Compare (a) an existing STARK zkVM (RISC Zero, measured; SP1 noted as a non-FRI alternative) with a program-hash vk against (b) a custom fixed-shape AIR verifier. Criteria: verifier code size and auditability, determinism and the no-floating-point rule, proof size, and how many new trust assumptions it puts into consensus. Write the decision as an ADR.
- R5 **Measurement discipline.** Every number records: hardware, OS, toolchain and crate versions, security parameters (field, extension degree, blowup, queries, grinding bits, target security in bits), and the exact commit. Measurements must be reproducible with a single command.
- R6 **Hash choice.** Measure with SHA-256 (or Blake3) Merkle commitments, as Spec 03 §2.1 requires. If only Poseidon2 is practical, measure both and report the difference.

## Acceptance Criteria

- [ ] Benchmarks A, B, and C run from one documented command and produce a CSV/Markdown results table under `research/stark-spike/results/`.
- [ ] Every Spec 03 §2.1/§4 and Spec 02 §4 (STARK row) claim is marked confirmed, refuted, or revised, with the measured value next to it.
- [ ] ADR `docs/adr/0001-stark-verifier-architecture.md` records the R4 decision.
- [ ] A go/no-go memo (`research/stark-spike/README.md`) answers:
  1. Does Seed-Lifting fit under `MAX_STARK_PROOF_BYTES` with practical proving time (target: ≤ 10 min on a consumer laptop)? If yes, pursue the off-chain "proof of seed ownership" product track.
  2. Does `0xc6` aggregation beat native `0xc2` in witness bytes at N=16? If neither 1 nor 2 holds, demote `0xc6` to future work in the specs.
- [ ] Spike code is isolated from `crates/` (e.g. `research/stark-spike/`) and is not a dependency of the Sprint 1 crates.

## Out of Scope

- Consensus-grade verifier hardening, FFI, the Bitcoin Core patch, and block-level recursive folding (we may note feasibility, but no implementation).
- Production-quality AIR plugin SDK.

## Ordering

- Independent of Phase 0; can run in parallel. Its results replace Phase 0's `[UNMEASURED]` tags.
- Sprint 1 doesn't depend on this spike. Sprint 2 (`stark-crypto-vm`) does depend on the go/no-go outcome.
- Complex task: needs `design.md` and `implement.md` before `task.py start`.
