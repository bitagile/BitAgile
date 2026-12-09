# P1d: Verifier architecture ADR and go/no-go memo

## Goal

Turn the P1a–P1c measurements into decisions:
1. An ADR choosing the `0xc6` verifier architecture.
2. A go/no-go memo for `0xc6` and for the Seed-Lifting product track.
3. Spec annotations that resolve the `[UNMEASURED — Phase 1]` tags wherever there is now data.

## Read first

- The parent `prd.md` and `design.md`. design.md §5 lists the comparison targets.
- `research/stark-spike/results/results.csv`, `results.md`, and `plonky3-probe/RESULTS.md`.
- The `handoff.md` files from P1a, P1b, and P1c, including their open issues.
- `docs/specs/02-lifecycle-circuit-breaker.md` §3 and §4, and `docs/specs/03-stark-crypto-vm.md` (all of it).

## Dependencies

Start only after Claude has reviewed and passed P1a, P1b, and P1c. If a sibling task ended blocked, write the memo with the data that exists, and mark each affected conclusion **inconclusive**. Don't fill gaps with estimates presented as measurements.

## Allowed paths

- `docs/adr/0001-stark-verifier-architecture.md` (new)
- `research/stark-spike/README.md` (new; the memo)
- `docs/specs/02-lifecycle-circuit-breaker.md` and `docs/specs/03-stark-crypto-vm.md`: **annotation edits only** (see R3)
- `.trellis/tasks/12-09-p1d-verifier-adr-go-no-go/handoff.md`

## Requirements

- **R1 ADR.** Write it in standard ADR format: Context, Options, Decision, Consequences, Status = Proposed. Compare:
  - (a) a zkVM verifier with a program hash as the verifying key (measured: RISC Zero);
  - (b) a fixed-shape AIR verifier (measured proxy: Plonky3);
  - (c) no `0xc6` at all, demoted to future work;
  - (d) a note on non-FRI systems such as SP1 Hypercube/Basefold, which are not measured.

  Use these criteria, each tied to a specific CSV row or handoff:
  - proof size against 65,536 B;
  - verify time against 4 ms;
  - verifier RSS against 4 MiB;
  - verifier footprint and auditability;
  - hash-function compliance with Spec 03 §2.1, i.e. whether the stack relies on Poseidon2 anywhere;
  - determinism;
  - new trust assumptions in consensus.

  Status stays **Proposed**. The user makes the final call.
- **R2 Memo** (`research/stark-spike/README.md`). Keep it to 2 pages or less. Answer the two parent-PRD questions explicitly, each with a verdict of **GO**, **NO-GO**, or **INCONCLUSIVE** and the numbers behind it:
  1. Does Seed-Lifting fit under `MAX_STARK_PROOF_BYTES` with proving time of 10 minutes or less? If not, report the measured gap as a factor, and say what (recursion, accelerators, a relaxed cap) could plausibly close it. Label those remedies as hypotheses.
  2. Does `0xc6` aggregation at N = 16 beat native `0xc2` ML-DSA-44 (3,732 B per input) on witness bytes?

  Then give a recommendation for the Spec 03 status (keep, revise the profile, or demote to future work), and say whether the off-chain "proof of seed ownership" product is viable under the measured proving times. Proof size matters less off-chain.
- **R3 Spec annotations.** Wherever a measurement now exists, append it next to the existing tag, for example: `[UNMEASURED — Phase 1]` → `[MEASURED Phase 1: 212,345 B succinct, RISC Zero x.y, see results.csv row C1-succinct]`.
  - Don't change normative text or constants. Proposals to change them go in the memo.
  - Leave every tag without data unchanged.
- **R4 Traceability.** Every number in the ADR and the memo must trace to a `results.csv` row (cite `bench_id`/`variant`/`proof_kind`) or to a cited external source.

## Acceptance Criteria

- [ ] The ADR exists with all sections, evaluates options a–d, and cites a data row for every claim.
- [ ] The memo gives an explicit GO/NO-GO/INCONCLUSIVE verdict for each of the two questions.
- [ ] The spec diffs only add measurement annotations. Running `git diff docs/specs` shows no changes to normative text.
- [ ] No number appears that can't be traced to a source.
- [ ] `handoff.md` has all 7 sections.

## Out of Scope

- Changing the spec design (that comes in a follow-up task after the user decides), new benchmarks, and posting externally.
