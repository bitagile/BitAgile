# P1b: zkVM benchmark C — Seed-Lifting rescue relation

## Goal

Measure the seed-preimage rescue relation (Spec 02 §3.2) in RISC Zero: proof size, proving time, verify time, and verifier memory. The result decides whether rescue proofs can fit the `0xc6` limits (65,536 B, about 4 ms verify), and whether an off-chain "proof of seed ownership" product is practical (target: proving in 10 minutes or less on a laptop).

## Read first

- Parent `design.md`. **Binding.**
- `docs/specs/02-lifecycle-circuit-breaker.md` §3: the relation, plus the prior-art numbers (about 1.7 MB, 55 s to prove, 1.8 s to verify, as reported).
- P1a `handoff.md` and the `research/stark-spike/zkvm/` code: reuse its harness, CLI, and measurement wiring.

## Dependencies

**Start only after P1a has passed Claude's review.** P1a's handoff must be marked as reviewed.

## Allowed paths

- `research/stark-spike/zkvm/` (add the guest and host subcommands; don't break the A and B benchmarks)
- `research/stark-spike/run.sh` (the `c` branch, plus the `BITAGILE_PROVER_DEVICE` handling for all branches; defaults must reproduce P1a rows unchanged)
- `research/stark-spike/colab/` (new: the Colab notebook and its README)
- `research/stark-spike/results/`
- `.trellis/tasks/12-09-p1b-zkvm-seed-lifting-bench/handoff.md`

## Relation to prove (guest `seed_lift`)

**Public inputs**, committed to the journal:
- `target_output_key`: the 32-byte x-only BIP-341 output key Q of a key-path-only P2TR output
- `sighash`: 32 bytes; a placeholder that stands in for the rescue transaction digest
- `path`: the derivation path used

**Private witness**: the variant determines it (see the next table).

**Constraints**:
1. Derive the BIP-32 master key from the 64-byte seed with `HMAC-SHA512("Bitcoin seed", seed)`.
2. Derive the BIP-86 path `m/86'/0'/0'/0/0`. It mixes hardened and normal steps, so the guest needs secp256k1 point operations to derive the normal children.
3. Compute `P = k·G`.
4. Apply the BIP-341 tweak with no script tree: `Q = P + H_TapTweak(P)·G`.
5. Assert that `x(Q) == target_output_key`.
6. Commit `sighash` unchanged so the proof is bound to that rescue transaction.

| Variant | Private witness | Notes |
| :--- | :--- | :--- |
| `C1-seed` | 64-byte BIP-39 seed | The relation as written in Spec 02 §3.2 |
| `C2-mnemonic` | BIP-39 mnemonic and passphrase, then PBKDF2-HMAC-SHA512 with 2048 iterations to get the seed | Likely matches the prior-art setup, for a like-for-like comparison |
| `C2-pbkdf-{1,64,512}` | Same as C2, but with 1, 64, or 512 iterations | Used only to extrapolate how cost grows with iteration count. Label these as **non-standard**. |

Test vector: the BIP-39 mnemonic "abandon abandon … about" (12 words, empty passphrase). Check the resulting Q against the BIP-86 test vector for `m/86'/0'/0'/0/0`, with the expected value hard-coded in the test.

## Requirements

- R1 Implement the `seed_lift` guest with variants C1 and C2, chosen through the guest input.
- R2 Run each variant through the executor first and record its cycle count.
- R3 For C1 and C2 (2048 iterations), record both `composite` and `succinct` rows. For the PBKDF2 scaling variants, record `succinct` only.
- R4 Record accelerator usage for each run:
  - Measure with RISC Zero's accelerated `sha2` and `k256` crates, if they exist for this version.
  - Also measure C1 with no accelerators.
- R5 Correctness:
  - Positive: the host checks the committed `target_output_key` and `sighash`.
  - Negative (wrong seed): flip one bit of the seed. The guest assertion must fail, proving must fail, and the host must exit non-zero.
- R6 In `results.md`, compare C1 and C2 against both the prior art (about 1.7 MB, 55 s, 1.8 s, measured on an M4 Max) and the Spec targets in design §5.

## Acceptance Criteria

- [ ] `./research/stark-spike/run.sh c` reproduces every C row.
- [ ] The BIP-86 test-vector check passes both natively on the host and inside the guest.
- [ ] The negative test is rejected, and the host exits non-zero.
- [ ] `results.csv` has rows for C1 (composite and succinct, accelerated and not) and C2 (composite and succinct), plus the PBKDF2 scaling rows. Any run longer than 60 minutes is recorded as `timeout`.
- [ ] Benchmarks A and B still run unchanged, verified by re-running `run.sh a`.
- [ ] `handoff.md` is written with all 7 sections.

## Out of Scope

- Real transaction construction or sighash computation (the sighash is a placeholder), recursion beyond RISC Zero's built-in succinct receipts, and P2PKH/P2WPKH address variants (note them as future work).
