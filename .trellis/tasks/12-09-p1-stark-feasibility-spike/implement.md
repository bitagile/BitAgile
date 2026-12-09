# Implement: Phase 1 task map (parent)

The parent task holds no code. Gemini implements each child, and Claude reviews each child before the next gate opens.

## Order and gates

```text
P1a (harness + A/B) ──review──► P1b (Seed-Lifting C) ──review──┐
P1c (Plonky3 probe)  ──review──────────────────────────────────┼──► P1d (ADR + memo) ──review──► user decision
```

| Child | Starts when | Gemini session command |
| :--- | :--- | :--- |
| `12-09-p1a-zkvm-pq-sig-bench` | now | `python3 ./.trellis/scripts/task.py start .trellis/tasks/12-09-p1a-zkvm-pq-sig-bench` |
| `12-09-p1c-plonky3-fixed-air-probe` | now (parallel with P1a; separate directory) | `python3 ./.trellis/scripts/task.py start .trellis/tasks/12-09-p1c-plonky3-fixed-air-probe` |
| `12-09-p1b-zkvm-seed-lifting-bench` | after Claude has reviewed P1a | `python3 ./.trellis/scripts/task.py start .trellis/tasks/12-09-p1b-zkvm-seed-lifting-bench` |
| `12-09-p1d-verifier-adr-go-no-go` | after Claude has reviewed P1a, P1b and P1c | `python3 ./.trellis/scripts/task.py start .trellis/tasks/12-09-p1d-verifier-adr-go-no-go` |

If P1a and P1c run in two Gemini sessions at the same time, each session must start only its own task. Both write to `results/results.csv` in append-only mode, so rows may interleave. That is expected.

## Review gate (Claude)

For each child, Claude:
1. reads `handoff.md`;
2. checks `git status` against the child's allowed paths;
3. re-runs the cheapest validation command, plus any result Claude doubts;
4. checks the work against the child's acceptance criteria;
5. writes `review.md` in the child task directory with a verdict of `PASS` or `CHANGES REQUESTED` and the findings.

A child is done only when `review.md` says `PASS`. Gemini addresses `CHANGES REQUESTED` items in the same task.

## Commits

Neither Gemini nor Claude commits without the user's instruction. After a child passes review, the user decides when to commit. A suggested message is `research(stark-spike): <child summary>`.

## Rollback

All spike output lives under `research/stark-spike/` and `docs/adr/`. Specs only gain annotations in P1d. To roll back, delete those paths or revert the P1d annotation commit.
