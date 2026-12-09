# Implement: P1a

Work in order. Each checkpoint must pass before you continue.

1. **Toolchain**
   - Install the RISC Zero toolchain (`rzup`) at the latest stable release.
   - Record the version in `research/stark-spike/zkvm/README.md`.
   - Look up the current RISC Zero API docs on docs.rs for that version. The API changes between major versions, so don't rely on memory.
   - Checkpoint: the RISC Zero hello-world (multiply) template proves and verifies on this machine.
2. **Scaffold**
   - Create `research/stark-spike/` per parent design §2: `run.sh`, `env.sh`, `.gitignore` (`*.proof`, `*.bin`, `results/raw/*.receipt`), `results/results.csv` with the exact design §4 header line, and `zkvm/` from the RISC Zero template.
   - Give `zkvm/` its own `[workspace]`.
   - Release profile: `lto = "thin"`, `codegen-units = 1`.
   - Checkpoint: `./research/stark-spike/run.sh c` and `./research/stark-spike/run.sh p3` print their "not implemented" messages and exit 0.
3. **Vectors**
   - Add a host-side `vectors` module that implements PRD R2.
   - Add a unit test that the 16 signatures verify natively on the host.
   - Checkpoint: `cargo test --release -p host` passes.
4. **Guest**
   - Implement the `mldsa_verify` guest (PRD R3).
   - Run it in the executor only (no proving) for n = 1 and n = 16, and print cycle counts.
   - Checkpoint: the executor journal shows `all_valid == true`. Record the cycle counts.
5. **Host CLI**
   - `host prove {A|B} {composite|succinct} --out <dir>` writes the receipt and a JSON line with the measurements.
   - `host verify <receipt>` verifies, timing only the verify call: median of 10 runs, in-process (design §3.3).
   - `host negative {A|B}` runs the tamper test from PRD R5.
6. **Measurement wiring**
   - In `run.sh a` / `run.sh b`: prove once per receipt kind, then run `verify` under `/usr/bin/time -l` in a separate process (plus one no-op baseline run).
   - Parse "maximum resident set size" (bytes on macOS) and convert it to MiB.
   - Append the rows to `results.csv` and save raw logs to `results/raw/`.
   - Prove timing follows design §3.2: 3 runs if under 10 minutes, otherwise 1.
7. **Accelerators**: if RISC Zero offers accelerated SHA-3/Keccak crates for this version, add an accelerated variant behind a cargo feature, and measure both.
8. **Report**
   - Generate `results/results.md` from the CSV, using a small script in `research/stark-spike/` with no new heavy dependencies.
   - Include the PRD R6 derived metric.
9. **Handoff**: write `.trellis/tasks/12-09-p1a-zkvm-pq-sig-bench/handoff.md` (parent design §6), then stop.

## Validation commands (put all of them in the handoff with exit codes)

```bash
cd research/stark-spike/zkvm && cargo test --release
./research/stark-spike/run.sh a
./research/stark-spike/run.sh b
cd research/stark-spike/zkvm && cargo run --release -p host -- negative A; echo "exit=$?"   # must be non-zero
cd research/stark-spike/zkvm && cargo run --release -p host -- negative B; echo "exit=$?"   # must be non-zero
git status --short   # only allowed paths changed
```

## Rules
- Don't commit and don't push.
- Don't edit `docs/`, `crates/`, or other tasks' files.
- If you're blocked for more than about 1 hour on toolchain or API problems, write what you tried in the handoff under "Open issues" and stop. Don't redesign the benchmark.
