# Implement: P1b

Work in order. Each checkpoint must pass before you continue.

1. **Prerequisite check**: confirm that P1a's `handoff.md` exists and is marked reviewed, and that `./research/stark-spike/run.sh a` still runs. If either fails, stop.
2. **Native reference first**
   - In the host, implement the full relation natively with standard crates (`bip39`, `bitcoin` or `bip32` + `k256`/`secp256k1`).
   - Add a test asserting the BIP-86 vector for `m/86'/0'/0'/0/0` from the "abandon … about" mnemonic.
   - Checkpoint: the test passes.
3. **Guest `seed_lift`**
   - Write a pure-Rust guest. Use crates that build for the RISC Zero target, such as `hmac`, `sha2`, `pbkdf2`, and `k256`.
   - Check the current RISC Zero docs for accelerated `sha2`/`k256` patch crates for your exact version, and put them behind a cargo feature `accel`.
   - Checkpoint: the executor-only run for C1 matches the native Q. Record the cycle counts for C1 and C2.
4. **Host CLI**: add `prove C {C1-seed|C2-mnemonic|C2-pbkdf-N} {composite|succinct} [--accel]` and `negative C`. Reuse P1a's `verify` and measurement code; don't fork it.
5. **run.sh c**
   - Order the runs from cheapest to most expensive: C2-pbkdf-1, C2-pbkdf-64, C1-seed (with and without `--accel`), C2-pbkdf-512, then C2-mnemonic.
   - Apply the 60-minute cap with `timeout`/`gtimeout`. Record `timeout` rows instead of aborting.
6. **Report**: regenerate `results.md` with the R6 comparison table.
7. **Regression check**: re-run `./research/stark-spike/run.sh a` and confirm that row's results are in line with P1a's. Note any drift above 20%.
8. **Handoff**: write `handoff.md` (parent design §6), then stop.

## Validation commands (put all of them in the handoff, with exit codes)

```bash
cd research/stark-spike/zkvm && cargo test --release
./research/stark-spike/run.sh c
cd research/stark-spike/zkvm && cargo run --release -p host -- negative C; echo "exit=$?"   # must be non-zero
./research/stark-spike/run.sh a
git status --short
```

## Rules

Same as P1a: no commit, no push, allowed paths only. If you're blocked for more than about 1 hour, document it under "Open issues" and stop.
