# Phase 1 STARK feasibility spike: go/no-go memo

- **Date**: 2026-12-11 (updated 2026-12-16 with Apple M4 Pro Metal C1 measurement)
- **Status**: decided (ADR 0001 accepted; Track P off-chain attestation spec drafted in [`docs/specs/05-seed-ownership-attestation.md`](../../docs/specs/05-seed-ownership-attestation.md))
- **Inputs**: `results/results.csv` (43 rows), `results/results.md`, `plonky3-probe/RESULTS.md`, and the P1a/P1b/P1c handoffs and reviews
- **Decision record**: [`docs/adr/0001-stark-verifier-architecture.md`](../../docs/adr/0001-stark-verifier-architecture.md)

Every number cites a `bench_id/variant` row in `results.csv`, a named review file, or an external source. Anything not measured is marked **[estimate]** or **[hypothesis]**.

## Verdicts

| Question (parent PRD) | Verdict | Deciding numbers |
| :--- | :--- | :--- |
| **Q1. Does Seed-Lifting fit under `MAX_STARK_PROOF_BYTES` (65,536 B) with ≤ 10 min proving on a laptop?** | **NO-GO on chain** · **GO off chain** | Proof **223,402 B = 3.41× the cap** (`C/C1-seed_succinct_accel_cuda`, `C/C1-seed_succinct_accel_metal`). Proving: **5.05 s on an L4 GPU** (`C/C1-seed_succinct_accel_cuda`) and **149.27 s (2.49 min) measured on an Apple M4 Pro laptop with Metal** (`C/C1-seed_succinct_accel_metal`, 11.14 ms verify, 2.39 MiB net RSS), well within the 10 min ceiling. |
| **Q2. Does `0xc6` aggregation at N = 16 beat native `0xc2` ML-DSA-44 (3,732 B per input)?** | **NO-GO** | 16-input succinct receipt **224,260 B = 14,016 B per input**, **+275.6% vs native** (`B/mldsa44_16x_succinct_accel_cuda`). Break-even would need N ≈ 60 inputs per proof, and every N exceeds the cap because the seal is constant (222,668 B for n = 1 and n = 16). |

The Phase 1 PRD set the rule in advance: *"If neither 1 nor 2 holds, demote `0xc6` to future work."* Neither holds on chain.

## Comparison with the targets

| Metric | Target | Best measured | Worst measured | Gap |
| :--- | :--- | :--- | :--- | :--- |
| Proof size (zkVM) | 65,536 B | 223,300 B (`A/mldsa44_1x_succinct_accel`) | 224,260 B (`B/…_succinct_accel_cuda`) | 3.41–3.42× |
| Proof size (fixed-shape proxy) | 65,536 B | 622,706 B (`P3/keccak_air_2p16_sha256_sec100`) | 1,241,076 B (`P3/keccak_air_2p20_keccak256_default`) | 9.5–18.9× |
| Verify time (zkVM, reference Mac) | 4 ms | 10.05 ms (`A/mldsa44_1x_succinct_accel`) | 12.71 ms (C2-mnemonic receipt, P1b review addendum) | 2.5–3.2× |
| Verify time (proxy) | 4 ms | 14.13 ms (`P3/keccak_air_2p20_sha256_default`) | 26.85 ms (`P3/keccak_air_2p16_sha256_sec100`) | 3.5–6.7× |
| Verifier net RSS (zkVM) | 4 MiB | 2.16 MiB (`C/C2-pbkdf-1_succinct_accel`) | 6.61 MiB (`A/mldsa44_1x_composite_sw`, composite) | succinct fits |
| Verifier net RSS (proxy) | 4 MiB | 12.33 MiB | 14.20 MiB | 3.1–3.6× |
| Provable soundness | ≥ 100-bit PQ | 58–59 bits (`P3/*`) | 41.57 bits (RISC Zero 3.1.0, P1a review) | not met |
| SHA-256 commitment cost (proxy) | — | 0.998× Poseidon2 size, faster verify | 1.000× | **no penalty** |

## Comparison with prior art (Seed-Lifting)

The reported April 2026 bitcoin-dev BIP-86 recovery PoC (risc0) gives ~1.7 MB, ~55 s prove, and ~1.8 s verify on an M4 Max *(reported)*. Our C1 receipt is **223,402 B**, proves in **5.05 s on an L4**, and verifies in **12.36 ms on the M4 Pro** (P1b review addendum). That is ~7.6× smaller and ~145× faster to verify. The likely reasons are a succinct rather than composite receipt, plus the RISC Zero `sha2`/`k256` precompiles (14.2× fewer cycles: `C/C1-seed_executor_sw` 13.9 M vs `…_accel` 0.98 M) **[hypothesis about the PoC's settings]**.

Proving from the 64-byte seed (C1) rather than from the mnemonic (C2, 2,048 PBKDF2-HMAC-SHA512 iterations: 63.8 M cycles, 232.6 s on an L4) is sufficient. A quantum attacker cannot invert HMAC-SHA512 from the public key, and SHA-512 is not accelerated in RISC Zero.

## Recommendations

1. **Spec 03: demote `0xc6` to future work** for the BitAgile v1 activation proposal (ADR option c). Keep the spec as a research document and keep §5 rule 4.
2. **Off-chain "proof of seed ownership": viable — pursue as the product track (`Track P / C5b`).** C1 proves in **5.05 s** on an NVIDIA L4 GPU (`C/C1-seed_succinct_accel_cuda`) and **149.27 s (2.49 min)** measured on an Apple M4 Pro laptop (`C/C1-seed_succinct_accel_metal`, `11.14 ms` verify, `2.39 MiB` net RSS). Proof size and the 4 ms budget don't matter off chain. The versioned off-chain attestation format (`bitagile.seed-attest.v1`) is specified in [`docs/specs/05-seed-ownership-attestation.md`](../../docs/specs/05-seed-ownership-attestation.md). Caveats:
   - Proofs must be generated on the holder's own device. A service must never see the seed.
   - MPC and multisig custody have no single seed and need a different relation.
3. **Fixed-shape verifier: keep as a research track only.** The one result worth carrying forward is that SHA-256 commitments cost nothing over Poseidon2. Gate for reopening `0xc6`: one real signature (or C1) AIR at width ≤ 64 with SHA-256 commitments and a zero-copy verifier, measured against all six limits.
4. **Spec follow-ups (completed in v0.3.1):**
   - `OP_STARK_VERIFY` / `0xc6` removed from v1 activation scope (ADR 0001, Specs 00–04, README, Delving note);
   - S2 rescue path without `0xc6` documented in Spec 02 §3 (commit-delay-reveal for unexposed hashes; freeze for exposed keys).

## Hypotheses, not measured

- Width ≤ 64 fixed-shape proofs ≈ 40–50 KB (P1c handoff §7).
- STARK-in-STARK recursion into a narrow SHA-256 verifier could bring a zkVM receipt under 64 KB. Not attempted. Groth16 wrapping is excluded: it is not post-quantum and needs a trusted setup.
- Block-level folding to ~22.5 B per input (Spec 03 §4.2): untested.

## Data caveats

- Colab rows (`*_cuda*`) prove on NVIDIA L4 GPUs. Their `verify_ms` was measured on the Colab Xeon (~23 ms). Mac verify times for those receipts are in the P1b review addendum (12.36–12.71 ms).
- Several CUDA prove times are single runs.
- `*_cuda_repro` and the C CUDA rows were proved with guest ELFs exported from the reference Mac, because guest builds were not yet reproducible across platforms (task `p1b2`).
