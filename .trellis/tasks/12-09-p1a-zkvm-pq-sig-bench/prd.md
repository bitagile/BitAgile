# P1a: zkVM benchmarks A+B — ML-DSA-44 verify, single and 16-batch

## Goal

Build the spike harness and measure, in RISC Zero, what it costs to prove ML-DSA-44 signature verification: one signature (Benchmark A), and 16 signatures in a single proof (Benchmark B). These numbers decide whether `0xc6` aggregation can beat native `0xc2` witnesses.

## Read first

- Parent `design.md` (`.trellis/tasks/12-09-p1-stark-feasibility-spike/design.md`). It sets the layout, measurement protocol, results schema, and handoff format. **It is binding.**
- `docs/specs/03-stark-crypto-vm.md` §2 and §4 for context.

## Dependencies

None. This task creates the shared harness that P1b extends. P1c can run in parallel.

## Allowed paths

- `research/stark-spike/` except `plonky3-probe/` (that belongs to P1c)
- `.trellis/tasks/12-09-p1a-zkvm-pq-sig-bench/handoff.md`

## Requirements

- R1 **Harness**
  - Create `research/stark-spike/{run.sh, env.sh, .gitignore, results/}` and the standalone RISC Zero project `research/stark-spike/zkvm/`, with its own `[workspace]`.
  - `run.sh` takes `a | b | c | p3 | all`.
    - `c` prints "not implemented (P1b)" and exits 0 until P1b lands.
    - `p3` runs `plonky3-probe/run.sh` if that file exists; otherwise it prints "not implemented (P1c)" and exits 0.
  - `env.sh` prints the hardware and environment fields listed in design §3.8.
- R2 **Deterministic test vectors**
  - Generate ML-DSA-44 keypairs from fixed 32-byte seeds ξ = `SHA256("bitagile-spike-A" || i)` (`i` = 0..15, one byte) using the RustCrypto `ml-dsa` crate's seed-based keygen.
  - Messages are 32-byte `SHA256("bitagile-spike-msg" || i)`, standing in for sighashes.
  - Sign deterministically on the host.
  - Use the same crate version in host and guest. If it doesn't build for the RISC Zero guest target, record that in the handoff and use the closest pure-Rust FIPS 204 implementation that does build.
- R3 **Guest `mldsa_verify`**
  - Input: a list of `(pk, msg, sig)`.
  - For each triple, run FIPS 204 `ML-DSA.Verify` in the guest.
  - Commit to the journal: `n`, `SHA256(pk_i || msg_i)` for each `i`, and one `all_valid: bool`.
  - Proving must succeed whether signatures are valid or not; the journal carries the result.
- R4 **Benchmark A (n = 1) and Benchmark B (n = 16).**
  - For each, record a `composite` receipt row and a `succinct` receipt row (recursion compressed) in `results/results.csv`, following the design §4 schema.
  - Record whether any RISC Zero accelerated crates (patched `sha2`/`sha3`/Keccak) were used. If accelerated SHAKE/Keccak is available for the chosen version, measure both `accelerators=none` and accelerated.
- R5 **Correctness**
  - Positive runs: the host checks `all_valid == true` and that the per-item hashes match.
  - Negative runs: flip one bit of `sig_0`. The host must see `all_valid == false` and exit non-zero for the negative-test subcommand. Log both outcomes under `results/raw/`.
- R6 **Derived metric**: in `results/results.md`, for Benchmark B, report `proof_bytes / 16` next to the native ML-DSA-44 witness of 3,732 B per input, and the percentage saved or lost.

## Acceptance Criteria

- [ ] `./research/stark-spike/run.sh a` and `./research/stark-spike/run.sh b` complete on a clean checkout. The build step is documented in `research/stark-spike/zkvm/README.md`.
- [ ] `results.csv` contains at least 4 rows (A/B × composite/succinct), plus accelerated variants if those were available. Every column is filled, using `n/a` only where design §4 allows it.
- [ ] Negative tests run, and the host rejects the tampered input in both A and B.
- [ ] Verifier peak RSS is measured with `/usr/bin/time -l` in a separate process, with the baseline subtracted, as design §3.4 requires.
- [ ] No proof file over 1 MB is committed; `.gitignore` covers them.
- [ ] `handoff.md` is written with all 7 sections from design §6.

## Out of Scope

- Seed-Lifting (P1b), Plonky3 (P1c), conclusions and the ADR (P1d), SP1, and Groth16.
