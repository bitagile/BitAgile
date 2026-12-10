# ADR 0001: STARK verifier architecture for the `0xc6` leaf

- **Status**: **Accepted** by the project owner, 2026-12-11. Spec changes: v0.3.0 (Specs 00–04, README, roadmap, Delving note).
- **Deciders**: project owner. Analysis by Claude, from Phase 1 measurements (P1a–P1c).
- **Related**: Spec 03 §2.3 and §5, Spec 02 §3–§4, `research/stark-spike/README.md` (go/no-go memo), `research/stark-spike/results/results.csv`

Row citations use `bench_id/variant`. Every row is in `results.csv` unless a review file is named.

## Context

Spec 03 asks one fixed on-chain verifier (`OP_STARK_VERIFY`, leaf version `0xc6`) to accept proofs for signature schemes and rescue relations that are added after activation. The profile sets hard limits:

| Limit | Value | Source |
| :--- | :--- | :--- |
| Proof size | ≤ 65,536 B | Spec 03 §2.1 |
| Verify time per proof | ≤ 4 ms (800 VCU × 5 µs) | Spec 02 §4 |
| Verifier memory | ≤ 4 MiB | Spec 03 §5 rule 2 |
| Commitment hash | SHA-256 or another standard hash; no algebraic hash on chain | Spec 03 §2.1 |
| Security | ≥ 128-bit classical / ≥ 100-bit post-quantum target | Spec 03 §2.1 |
| Verifying key | reproducible bit for bit by third parties | Spec 03 §5 rule 4 |

Spec 03 §2.3 left the architecture open. Phase 1 measured two candidates on the reference machine (Apple M4 Pro) and on Colab GPUs.

## Options

- **(a) zkVM verifier, program hash as verifying key.** Measured: RISC Zero 3.1.0 (P1a, P1b).
- **(b) Fixed-shape AIR verifier.** Measured with a proxy: Plonky3 `KeccakAir` (P1c). No signature AIR was built.
- **(c) No `0xc6` in the activation soft fork.** The leaf moves to future work; BitAgile v1 ships the native leaves (`0xc0`/`0xc2`/`0xc4`) and the lifecycle rules.
- **(d) Non-FRI proof systems** (e.g. SP1 Hypercube / multilinear Basefold). Not measured. Noted only.

## Evaluation

| Criterion | Target | (a) RISC Zero, measured | (b) Plonky3 proxy, measured |
| :--- | :--- | :--- | :--- |
| Proof size | ≤ 65,536 B | **223,300–224,260 B** succinct, constant in N (`A/mldsa44_1x_succinct_accel`, `B/mldsa44_16x_succinct_accel_cuda`, `C/C1-seed_succinct_accel_cuda`): **3.41–3.42× over** | **622,706–1,241,076 B** (`P3/keccak_air_*`): **9.5–18.9× over** with a 2,633-column trace |
| Verify time | ≤ 4 ms | **10.05 ms** (`A/mldsa44_1x_succinct_accel`); 12.36–12.71 ms for B/C receipts on the Mac (P1b review addendum 2026-12-11): **~2.5–3.2× over** | **14.1–26.8 ms**: **3.5–6.7× over** |
| Verifier memory, net | ≤ 4 MiB | **2.27 MiB** with embedded guest (`A/mldsa44_1x_succinct_accel`) ✅; ~4.1–4.3 MiB with the ELF-loading override (P1b review addendum) | **12.3–14.2 MiB** ✗, dominated by `postcard` allocation of a wide-trace proof |
| Commitment hash | SHA-256 / standard | **Poseidon2 only**: `with_hashfn("sha-256")` panics in 3.1.0 (P1a handoff) ✗ | SHA-256 supported. **No size penalty** (0.998–1.000× Poseidon2) and **faster verify** (e.g. `P3/keccak_air_2p20_sha256_default` 14.13 ms vs `…_poseidon2_default` 18.59 ms) ✅ |
| Security | ≥ 100-bit PQ, provable preferred | toy model **97.14**, conjectured-strict **74.88**, proven **41.57** bits (risc0-zkvm 3.1.0 soundness tests; P1a review) ✗ | conjectured **100** (LDT), proven **58–59** bits (`P3/*`) ✗ on provable |
| Auditability | small, monomorphic verifier | whole zkVM recursion stack and circuit; not measured, but much larger than (b) | verify-only binary 1,004 KiB stripped; ~49,630 SLoC of `p3-*` code on the SHA-256-only verify path (P1c `RESULTS.md`). A purpose-built verifier is plausibly ~2–3.5k LOC **[hypothesis]** |
| Reproducible verifying key | bit for bit, cross-platform | **Not met**: the non-Docker guest build gave different image IDs on aarch64 macOS vs x86_64 Linux (P1b review addendum). Fix in progress (task `p1b2`) | Not tested. The preprocessed commitment is deterministic by construction **[hypothesis]** |
| Expressiveness | arbitrary future schemes | any Rust program. ML-DSA-44 ✅, full Seed-Lifting relation ✅ | only schemes that compile into the fixed shape; **no signature AIR measured** |
| Determinism / consensus surface | pinned, minimal | every zkVM semantic change is a consensus change | fixed by the shape and profile |

### What the proxy does and doesn't say about (b)

The P1c rows use a 2,633-column Keccak trace. Width dominates the FRI openings (~10.5 KB per query, P1c handoff), so these rows bound (b) from above, not from below. A trace of width ≤ 64 is estimated at ~40–50 KB per proof (P1c handoff §7). That figure is **a hypothesis, not a measurement**, and it says nothing about whether ML-DSA or the Seed-Lifting relation fits in 64 columns at degree ≤ 3.

## Decision (proposed)

1. **Adopt (c) for the activation soft fork.** `0xc6` / `OP_STARK_VERIFY` is removed from the BitAgile v1 activation proposal and moves to future work. This applies the go/no-go rule fixed in advance in the Phase 1 PRD: neither Seed-Lifting under the cap nor aggregation at N = 16 met its target (see the memo).
2. **Reject (a) for consensus.** Every measured RISC Zero receipt exceeds the size and verify-time limits whatever N is, the only commitment hash is algebraic, and the provable soundness is 41.57 bits. **Keep RISC Zero for off-chain use**: the seed-ownership attestation (memo, Q1) depends on its expressiveness and GPU proving speed, and none of the consensus limits apply off chain.
3. **Keep (b) as a research track**, not a spec commitment. Its next gate is one measurement: a real signature-verification AIR (or the C1 relation) in a ≤ 64-column shape with SHA-256 commitments and a zero-copy verifier, measured against the Context limits. Until then, Spec 03 stays a research document.
4. **(d)** is reconsidered only if a non-FRI system offers a provable post-quantum soundness argument, standard-hash commitments, and a small verifier.

## Consequences

- The activation soft fork gets smaller: leaf versions `0xc2`/`0xc4`, `OP_CHECKAGILESIG`, and the lifecycle rules. The "add algorithms without further forks" claim no longer holds for v1. New native suites need a soft fork each (Spec 00 §2.1 already says so for native `alg_tag`s). Specs 00, 01, 03, and 04, the README, and the Delving note need a follow-up edit to say so. **The owner decides that edit; this ADR does not make it.**
- The Seed-Lifting rescue path for S2 (Spec 02 §3) loses its on-chain verifier. A consensus rescue path needs either a future `0xc6`, or a commit/reveal scheme as discussed in BIP-361. Spec 02 §3 needs a follow-up decision.
- The seed-ownership attestation becomes the main product use of the Phase 1 work (`roadmap.md` §5).
- Sprint 2 (`stark-crypto-vm`) is not started. Its slot goes to the (b) research measurement, if the owner wants that track.
- Spec 03 §5 rule 4 (reproducible verifying keys) stays. It applies to any future `0xc6`, and Phase 1 showed it is not free.
