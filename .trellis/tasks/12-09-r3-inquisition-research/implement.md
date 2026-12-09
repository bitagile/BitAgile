# Implement: Inquisition research

1. Create `research/inquisition/` and `.gitignore` with the entry `.ext/`.
2. Make shallow clones (`--depth 1`, or `--filter=blob:none` when history is needed) into `research/inquisition/.ext/`:
   - the bitcoin-inquisition/bitcoin repository, current default branch;
   - the bitcoin/bips repository, to read BIP-360 and its assets;
   - any public BIP-360 implementation you find.
   Don't build anything unless a question can't be answered without a build. Building Inquisition is optional; if you do build it, record the build time.
3. Answer questions 1 to 6 in `report.md`, citing every claim with a link, a commit hash, or a file path inside a clone.
4. Write `port-plan.md` with ordered steps. For each step, give: goal, files touched, estimated size, acceptance test, and dependencies (Sprint 1 crates, FFI).
5. Write `handoff.md`, then stop.

## Validation commands (put these in the handoff with their exit codes)

```bash
test -f research/inquisition/report.md && test -f research/inquisition/port-plan.md && echo ok
git status --short   # only research/inquisition/ (excluding .ext/) and handoff.md
```

## Rules

- No commits, no pushes.
- Don't open PRs or issues upstream, and don't post anywhere.
- Only the allowed paths.
