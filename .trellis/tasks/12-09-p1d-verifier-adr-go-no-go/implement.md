# Implement: P1d

1. **Prerequisite check.** Confirm that the P1a, P1b, and P1c handoffs exist and have been reviewed. Then list the rows in `results.csv` grouped by `bench_id`. If any benchmark is missing, note it and follow the "inconclusive" rule in the PRD.
2. **Comparison table.** Build one table in the memo draft with these columns: metric, target (from parent design §5), best measured value with its row ID, worst measured value with its row ID, and gap factor.
3. **ADR.** Write `docs/adr/0001-stark-verifier-architecture.md` covering options a–d, with Status set to Proposed.
4. **Memo.** Write `research/stark-spike/README.md` with the verdicts, the comparison table, the recommendation, and a "hypotheses, not measured" section.
5. **Spec annotations.** In Specs 02 and 03, add `[MEASURED Phase 1: …]` annotations only. Afterwards, run `git diff docs/specs` and check that every hunk is annotation-only.
6. **Handoff.** Write `handoff.md`, following parent design §6, then stop.

## Validation commands (put all of them in the handoff, with exit codes)

```bash
git diff --stat
git diff docs/specs | grep '^[-+]' | grep -v '^[-+][-+]' | grep -v 'MEASURED Phase 1'   # expected: only the old line versions of annotated lines
python3 -c "import csv;print(sum(1 for _ in csv.DictReader(open('research/stark-spike/results/results.csv'))))"
```

## Rules

- No commits and no pushes.
- Edit only the allowed paths.
- Never present an estimate as a measurement.
