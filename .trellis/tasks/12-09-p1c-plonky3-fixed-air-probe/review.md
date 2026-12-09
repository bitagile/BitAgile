# Review: P1c — Plonky3 fixed-shape AIR probe

- **Reviewer**: Claude
- **Date**: 2026-12-09
- **Reviewed**: commit `5cf8e63` (merged to `main` via PR #7 before this review)
- **Verdict**: **PASS** (with notes for P1d)

## What I re-ran

| Check | Result |
| :--- | :--- |
| `cargo test --release` in `plonky3-probe/` (fresh target dir) | pass (`roundtrip_and_tamper_all_three_hashes_at_2_pow_10`) |
| `prove --log-rows 16 --hash sha256` (default preset) | proof = **1,140,530 B**, byte-identical to the `results.csv` row |
| `verify` same proof, median of 10 | 16.87 ms vs. recorded 15.81 ms (+7%, within run-to-run noise) |
| `verify --tamper` | rejected, exit 1 |
| Paths changed | only `research/stark-spike/` and the handoff |
| Files > 1 MB committed | none |
| Plonky3 pinned | git rev `0d803737…`, `Cargo.lock` committed |

## Acceptance criteria

| Criterion | Status |
| :--- | :--- |
| `run.sh` reproduces every P3 row; build steps in README | ✅ (spot-checked one cell) |
| Every row records the Plonky3 rev and FRI parameters | ✅ |
| Tampered proofs rejected for each commitment hash | ✅ (see note N1) |
| R4 footprint recorded with method | ✅ |
| Only allowed paths changed | ✅ |
| `handoff.md` has all 7 sections | ✅ |

The `sec100` preset was skipped at 2^20 rows because of OOM. That's acceptable: the PRD required only one configuration tuned toward ≥ 100-bit security, and 6 were measured.

## Notes

- **N1 (nit) — tamper reason misreported.** The handoff says every tampered proof failed with a Merkle/opening error. In fact 4 of 15 cells (2× sha256, 2× poseidon2) were rejected at **deserialization** (`Serde Deserialization Error`): the flipped byte hit a postcard length/varint, so those 4 runs test the parser, not the verifier. The other 11 failed with `InvalidOpeningArgument(CapMismatch)`, which is a real cryptographic rejection. Not blocking for a proxy benchmark. If this harness is reused, tamper a decoded field element and re-serialize, so every negative run reaches the verifier.
- **N2 (for P1d) — proven vs. conjectured security.** Every row records `LDT=100, proven=58–59`. The 100-bit figure is *conjectured* (it relies on the FRI proximity-gap conjecture). The *provable* bound is ~58–59 bits. A consensus verifier argument must state which one it relies on; P1d's ADR has to surface this explicitly.
- **N3 (for P1d) — the width extrapolation is a hypothesis.** "W ≤ 64 → ~40–50 KB proofs" in the handoff is an estimate, not a measurement. P1d must label it that way.
- **N4 (positive, important).** Committing with SHA-256 instead of Poseidon2 costs **no proof size** (0.998–1.000×) and verifies *faster*. Spec 03 §2.1's "standard hashes only" rule is therefore cheap in a fixed-shape design. This is the most useful result of Phase 1 so far.
- **N5 — verifier memory and latency.** 12–14 MiB RSS and 14–27 ms are dominated by the 2,633-column proxy AIR and by `postcard` allocation. They say little about a narrow, zero-copy consensus verifier. P1d should treat them as an upper bound, not as the fixed-shape option's result.
