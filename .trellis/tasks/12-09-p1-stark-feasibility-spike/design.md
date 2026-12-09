# Design: Phase 1 STARK feasibility spike (shared conventions for P1a–P1d)

Every child task follows this document. Child tasks are implemented by Gemini and reviewed by Claude, so anything not written here or in the child task files is out of scope for the implementer.

## 1. Decisions already made (do not relitigate)

| # | Decision | Rationale |
| :--- | :--- | :--- |
| D1 | **Signature for Benchmarks A/B: ML-DSA-44** (FIPS 204, final). | FIPS 204 is final; ML-DSA is integer-only and has standardized seed keygen. FN-DSA (FIPS 206) is still a draft and needs floating point for keygen. |
| D2 | **Primary zkVM: RISC Zero** (`risc0-zkvm`, latest stable release at implementation time; record the exact version). | FRI-STARK based, so it matches Spec 03's FRI profile. It is also the stack used by the April 2026 seed-knowledge PoC (~1.7 MB proof, ~55 s prove, ~1.8 s verify reported), so our numbers compare directly. |
| D3 | **SP1 is not a primary target.** It is optional only if time remains, and only on a release ≥ 6.8.1 (a reported advisory covers 6.0.0–6.8.0). | Current SP1 ("Hypercube") uses a multilinear/Basefold proof system, not FRI. That is a different verifier-architecture option, worth noting in the ADR but not measuring now. |
| D4 | **Groth16 / SNARK wrapping is excluded.** | Not post-quantum, and needs a trusted setup. Both violate Spec 03 §2.1. |
| D5 | **The fixed-shape option is probed with Plonky3 directly** (P1c), using an existing hash AIR as a proxy workload. | A full in-circuit ML-DSA AIR is far too large for a spike. A proxy bounds the proof-size and verify-time floor of the fixed-shape approach. |
| D6 | **Algebraic hashes are measured, not assumed.** Wherever a stack uses Poseidon2 (or similar) internally, e.g. RISC Zero recursion, record it in the `hash` column. Where a choice is possible, measure a standard-hash (SHA-256 / Keccak) configuration alongside it. | Spec 03 §2.1 forbids algebraic hashes for on-chain commitments. The spike must report how much that rule costs. |

## 2. Directory layout (all spike code lives here; nothing under `crates/`)

```text
research/stark-spike/
├── README.md                 # P1d: go/no-go memo
├── run.sh                    # P1a creates: single entry point: ./research/stark-spike/run.sh {a|b|c|p3|all}
├── env.sh                    # P1a creates: prints hardware/OS/toolchain info used in every results row
├── zkvm/                     # P1a creates; P1b extends. Standalone RISC Zero project with its own [workspace]
│   ├── host/                 #   CLI: `prove <bench> <variant> --out <dir>` and `verify <proof-file>`
│   └── methods/guest/        #   guest programs: mldsa_verify (P1a), seed_lift (P1b)
├── plonky3-probe/            # P1c: standalone cargo project with its own [workspace]; Plonky3 pinned by git rev
│   └── run.sh
└── results/
    ├── results.csv           # append-only, schema in §4
    ├── raw/                  # per-run JSON and stdout logs
    └── results.md            # human-readable tables generated from results.csv
```

- Each sub-project declares its own `[workspace]` so a future root `Cargo.toml` can't capture it. Sprint 1 must add `exclude = ["research"]` to the root workspace.
- Don't commit generated proofs larger than 1 MB. Store their sizes and SHA-256 hashes in `raw/` instead, and add a `.gitignore` for proof binaries.

## 3. Measurement protocol

1. **Build:** release profile with `lto = "thin"` and `codegen-units = 1`. Never measure debug builds.
2. **Prove time:** wall-clock time of the host `prove` command. Report the median of 3 runs for runs under 10 minutes, or 1 run otherwise (note which).
3. **Verify time:** wall-clock time of the verify call only, excluding process start and file I/O. Report the median of 10 runs, measured in-process with `std::time::Instant`.
4. **Verifier peak memory:** run `verify` as its own process under `/usr/bin/time -l` on macOS (read "maximum resident set size", which is in **bytes**) or `/usr/bin/time -v` on Linux (in KB). Report MiB, and subtract the baseline RSS of a no-op invocation of the same binary (record both).
5. **Proof size:** the serialized byte length of exactly what a verifier would need: the proof/seal plus the claim/journal, excluding the image ID if it is a consensus constant. Report the seal and the journal separately.
6. **Correctness, required for every benchmark:**
   - (a) a positive run whose public output (journal) the host checks against the expected values;
   - (b) a negative run (tampered signature, or wrong seed) that makes proving fail or makes the journal report invalid. The host must detect that and exit non-zero.
   A benchmark without both doesn't count.
7. **Timeouts:** cap any single run at 60 minutes. If a run hits the cap, record `timeout` and the variant, and don't silently drop it.
8. **Hardware and environment:** every row records `env.sh` output: CPU model, core count, RAM, OS version, rustc version, and the zkVM/Plonky3 version or git rev. The user's Mac (Apple Silicon) is the reference machine. Prove on CPU only. If GPU/Metal acceleration is on by default, record it.
9. **Security parameters:** record the stack's claimed security level (conjectured or proven bits, as the stack reports it) and FRI parameters where they are exposed (log blowup, number of queries, PoW bits).

## 4. Results schema (`results/results.csv`, one row per measured configuration)

```text
bench_id,variant,stack,stack_version,proof_kind,n_items,cycles_or_rows,prove_s,verify_ms,proof_bytes,journal_bytes,verifier_peak_rss_mib,verifier_baseline_rss_mib,hash_in_commitments,security_bits_claimed,fri_params,accelerators,hardware,os,git_commit,notes
```

- `bench_id`: one of `A` (single ML-DSA-44), `B` (16× ML-DSA-44), `C` (Seed-Lifting), `P3` (Plonky3 probe).
- `proof_kind`: `composite`, `succinct`, or `plonky3`.
- `accelerators`: precompiles or patched crates used (e.g. `sha2-accel`, `k256-accel`, `none`).
- `git_commit`: the BitAgile repo commit the code ran from. Use `uncommitted+<short-hash-of-diff>` if the tree is dirty.

## 5. Spec 03 / Spec 02 targets the results are compared against

| Target | Source | Value |
| :--- | :--- | :--- |
| Max proof size | Spec 03 §2.1 `MAX_STARK_PROOF_BYTES` | 65,536 B |
| Verify time per proof | Spec 02 §4 (after Phase 0: 800 VCU × 5 µs) | ≤ 4 ms |
| Verifier memory | Spec 03 §5 | ≤ 4 MiB |
| 16-input aggregation saving | Spec 04 Sprint 2 gate | ≥ 60% witness bytes vs native `0xc2` (ML-DSA-44 native = 1,312 B pk + 2,420 B sig = 3,732 B per input, excluding script and control block) |
| Seed-Lifting proving time | Phase 1 PRD | ≤ 10 min on a consumer laptop |

The children report the numbers; P1d alone draws the conclusions.

## 6. Handoff protocol (Gemini → Claude review)

Each child task ends by writing `<task-dir>/handoff.md` with these exact sections:

1. **Summary** (≤ 5 lines)
2. **Files changed** (paths)
3. **Commands run**: each command with its exit code, plus the one command that reproduces all of the task's results
4. **Results**: the rows this task added to `results.csv`, as a Markdown table
5. **Correctness evidence**: positive and negative runs, and what the host checked
6. **Deviations from implement.md**: each with the reason
7. **Open issues / risks**

Then **stop**. Do not commit, start another task, or edit files outside the child task's allowed paths. Claude reviews against the child PRD's acceptance criteria. The task is finished only after that review passes.
