# P1c: Plonky3 fixed-shape AIR probe, SHA-256 vs Poseidon2 commitments

## Goal

Establish the lower bound on proof size and verification cost for the **fixed-shape AIR verifier** option (Spec 03 §2.3, option b). Do this directly in Plonky3, using an existing hash-permutation AIR as a proxy workload. Measure how much Spec 03 §2.1's rule to use only standard hashes (SHA-256 or Keccak, no Poseidon2) costs in proof size and verify time.

This is a **proxy** benchmark. It doesn't verify a signature. It answers one question: when FRI proofs are committed with standard hashes, how small and how fast can they be at trace sizes comparable to signature verification (2^16 to 2^20 rows)?

## Read first

- Parent `design.md`. **It is binding**, especially D5, D6, and §3–§4.
- `docs/specs/03-stark-crypto-vm.md` §2.1 (profile) and §2.3 (verifier architecture).

## Dependencies

None. This task can run in parallel with P1a. If P1a hasn't created `research/stark-spike/results/results.csv` yet, create the file with the exact header line from design §4. If P1a has created it, only append.

## Allowed paths

- `research/stark-spike/plonky3-probe/` (new standalone cargo project with its own `[workspace]`)
- `research/stark-spike/results/` (append rows and raw logs only; don't rewrite rows from other tasks)
- `.trellis/tasks/12-09-p1c-plonky3-fixed-air-probe/handoff.md`

`research/stark-spike/run.sh` belongs to P1a. Its `p3` branch calls `plonky3-probe/run.sh`, so don't edit `run.sh`.

## Requirements

- R1 **Pin Plonky3.** Pin it to a specific git rev or crates.io version and record that rev. Base the work on Plonky3's own examples crate. Plonky3 ships example AIRs such as Keccak, Blake3, and Poseidon2 permutation AIRs, plus configurable commitment hashes. Read the code at the pinned rev rather than relying on memory, because the API changes often.
- R2 **Configurations.** Measure a matrix of:
  - **Field:** KoalaBear (Spec 03). Also BabyBear, but only if the KoalaBear example doesn't exist at the pinned rev; record which one you used.
  - **Workload AIR:** the Keccak-f permutation AIR (or Blake3 if Keccak isn't available) at trace heights 2^16, 2^18, and 2^20 rows. Record the permutations per proof.
  - **Merkle/FRI commitment hash:** (i) SHA-256 if Plonky3 provides a SHA-256 MMCS/hasher at the pinned rev, (ii) Keccak-256, and (iii) Poseidon2. If SHA-256 isn't available, record that, and treat Keccak-256 as the standard-hash proxy.
  - **FRI parameters:** use Plonky3's standard example parameters (log_blowup, num_queries, proof-of-work bits). Record them, and record the conjectured security level they target. Also run one configuration with parameters adjusted toward ≥ 100-bit conjectured security if the defaults are lower.
- R3 **Metrics.** For each configuration, record:
  - proof size in bytes, using the serialized proof (`postcard` or bincode, as the example does; record which)
  - prove time
  - verify time (median of 10 runs, in-process)
  - verifier peak RSS, from a separate `verify` process under `/usr/bin/time -l` with the baseline subtracted (design §3.4)
- R4 **Verifier footprint.** Build a verify-only binary and report:
  - its stripped size in bytes
  - the number of lines of non-test Rust in the Plonky3 crates on the verify path (approximate, using `cargo tree` plus `tokei` or `wc -l`, and document the method)
  This is an auditability proxy for the ADR.
- R5 **Correctness.** Every configuration verifies successfully. A one-byte-flipped proof (choose a byte inside the FRI query section) is rejected. Log both.
- R6 **`plonky3-probe/run.sh`** runs the whole matrix, appends rows to `results.csv` with `bench_id=P3`, `proof_kind=plonky3`, and writes `plonky3-probe/RESULTS.md` with a table and a short note on hash-choice overhead (SHA-256 or Keccak vs Poseidon2: ratio of proof bytes and ratio of verify time).

## Acceptance Criteria

- [ ] `research/stark-spike/plonky3-probe/run.sh` reproduces every P3 row from a clean checkout. Build steps are in `plonky3-probe/README.md`.
- [ ] Every row has the exact Plonky3 rev and the FRI parameters.
- [ ] Negative (tampered-proof) runs are rejected for each commitment hash.
- [ ] The R4 footprint numbers are recorded together with the method used.
- [ ] Nothing outside the allowed paths changed.
- [ ] `handoff.md` contains all 7 sections from design §6.

## Out of Scope

- Writing a signature-verification AIR, recursion or aggregation, choosing an architecture (that belongs to P1d), and GPU proving.
