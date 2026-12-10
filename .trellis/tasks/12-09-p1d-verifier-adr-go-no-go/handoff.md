# Handoff: P1d — verifier architecture ADR and go/no-go memo

Written by Claude, at the owner's request ("P1d 你来写"). It needs the owner's review instead of a Claude self-review.

## 1. Summary
- ADR 0001 (Proposed): drop `0xc6` from the BitAgile v1 activation soft fork (option c); reject the zkVM verifier for consensus while keeping RISC Zero off chain; keep the fixed-shape verifier as a research track.
- Memo: Q1 Seed-Lifting is **NO-GO on chain** (223,402 B = 3.41× the cap) and **GO off chain** (5.05 s on an L4, ~2 min on a laptop CPU [estimate]). Q2 aggregation at N = 16 is **NO-GO** (+275.6% vs native).
- Specs 02/03 gained 10 `[MEASURED Phase 1: …]` annotations; normative text is unchanged.

## 2. Files changed
- `docs/adr/0001-stark-verifier-architecture.md` (new)
- `research/stark-spike/README.md` (new; the memo)
- `docs/specs/02-lifecycle-circuit-breaker.md`, `docs/specs/03-stark-crypto-vm.md` (annotations only)
- this file

## 3. Commands run
- `python3 -I` strip-annotations check: removing every `` `[MEASURED Phase 1: …]` `` from both specs reproduces `HEAD` byte for byte → `annotation-only: True` for both files (exit 0).
- `results.csv`: 42 rows, 21 fields each (checked when PR #21 was merged).

## 4. Results
See the verdict table and the comparison table in `research/stark-spike/README.md`.

## 5. Correctness evidence
Every number cites a `results.csv` row (`bench_id/variant`), a review addendum (Mac verify times; RISC Zero soundness figures checked against docs.rs), or the P1c `RESULTS.md`. Estimates and hypotheses are labeled.

## 6. Deviations from implement.md
- The Mac verify times for the CUDA receipts live in the P1b review addendum, not in `results.csv` rows. They are cited from there.

## 7. Open issues / decisions for the owner
1. Accept or amend the ADR (status is Proposed).
2. Spec edits that follow if it's accepted: remove `OP_STARK_VERIFY` from the activation scope (Specs 00/01/03/04, README, Delving note); choose the S2 rescue path without `0xc6` (Spec 02 §3).
3. Whether to open (a) a laptop-CPU measurement of C1 plus an attestation-format task for the seed-ownership product, and (b) the fixed-shape width ≤ 64 research measurement.
