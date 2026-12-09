# Implement: Roadmap R1 task map (parent)

This parent holds no code. Gemini implements each child, and Claude reviews it.

## Start commands (run in the Gemini session)

| Child | Can start | Command |
| :--- | :--- | :--- |
| Track L — lifecycle BIP draft | now | `python3 ./.trellis/scripts/task.py start .trellis/tasks/12-09-rl-lifecycle-bip-draft` |
| Track M — exposure scanner | now | `python3 ./.trellis/scripts/task.py start .trellis/tasks/12-09-rm-exposure-scanner-cli` |
| Inquisition research | now | `python3 ./.trellis/scripts/task.py start .trellis/tasks/12-09-r3-inquisition-research` |
| Inquisition deployment | not yet; Claude finishes planning it after the research task and Sprint 1 pass review | — |
| Dashboard D2: site | now (synthetic fixture) | `python3 ./.trellis/scripts/task.py start .trellis/tasks/12-09-rd2-exposure-dashboard-site` |
| Dashboard D1: dataset pipeline | after Track M review PASS | `python3 ./.trellis/scripts/task.py start .trellis/tasks/12-09-rd1-exposure-dataset-pipeline` |

These three can run in parallel because their allowed paths don't overlap. In each Gemini session, start only that session's task.

## Handoff protocol (same as Phase 1)

Each child ends by writing `<task-dir>/handoff.md` with these seven sections, then stops:

1. Summary (≤ 5 lines)
2. Files changed
3. Commands run, with exit codes, plus the single command that reproduces the results
4. Results / outputs
5. Correctness evidence
6. Deviations from `implement.md`, each with a reason
7. Open issues and risks

Gemini must not commit, push, or edit outside the child's allowed paths.

## Review gate (Claude)

Claude reads `handoff.md`, checks `git status` against the allowed paths, re-runs the validation commands, and checks the work against the acceptance criteria. Claude then writes `review.md` with a verdict of `PASS` or `CHANGES REQUESTED`. The project owner decides on commits and on any external posting.

## Rollback

Each child writes only to its own paths:
- `docs/bips/` for Track L
- `tools/exposure-scanner/` for Track M
- `research/inquisition/` for the research task

To roll back a child, delete its paths or revert its commit.
