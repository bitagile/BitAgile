# Implement: P1c

Work through these steps in order.

1. **Pin and explore**
   - Pick the latest tagged Plonky3 release (or a recent `main` rev if there is no recent tag) and record it.
   - Read the `examples` crate at that rev. List which AIRs, fields, and hashers exist, especially whether a SHA-256 MMCS/hasher is available.
   - Write that inventory into `plonky3-probe/README.md`.
   - Checkpoint: the inventory exists and maps every R2 matrix cell to an available component (or marks it unavailable).
2. **Scaffold**
   - Create `research/stark-spike/plonky3-probe/` as a standalone cargo project with its own `[workspace]`.
   - Add the Plonky3 git dependencies at the pinned rev.
   - Release profile: `lto = "thin"`, `codegen-units = 1`.
   - Checkpoint: an example prove + verify, copied or adapted from Plonky3 examples, runs at 2^16 rows with Poseidon2.
3. **Parameterize.** Add a CLI with `prove --field --air --rows --hash --fri-preset --out` and `verify <proof> [--tamper]`. Keep the Plonky3 config construction in one function per hash, so reviewers can compare them easily.
4. **Matrix.**
   - Implement `run.sh` for the R2 matrix, ordered from cheapest to most expensive.
   - Enforce the 60-minute cap per run.
   - Measure verifier RSS in a separate process under `/usr/bin/time -l` (macOS).
   - Append rows to `../results/results.csv` with the exact design §4 columns.
5. **Footprint.** Do R4: verify-only binary size, stripped (`cargo build --release --bin verify-only`, then `strip`, then `stat`), plus line counts for the verify path. Document the method.
6. **Report.** Write `plonky3-probe/RESULTS.md` (R6).
7. **Handoff.** Write `handoff.md` (parent design §6) and stop.

## Validation commands (list all of them in the handoff with exit codes)

```bash
cd research/stark-spike/plonky3-probe && cargo test --release
./research/stark-spike/plonky3-probe/run.sh
cd research/stark-spike/plonky3-probe && cargo run --release -- verify <one-proof> --tamper; echo "exit=$?"   # must be non-zero
git status --short
```

## Rules

- Don't commit or push.
- Change only the allowed paths.
- If you are blocked for more than about 1 hour, document what blocked you under "Open issues" and stop.
- Don't write a custom AIR beyond trivial glue.
