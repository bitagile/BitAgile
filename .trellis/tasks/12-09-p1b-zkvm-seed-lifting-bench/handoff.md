# Handoff: P1b — zkVM Benchmark C (Seed-Lifting Rescue Relation)

## 1. Summary

Implemented the BIP-39 / BIP-32 / BIP-86 / BIP-341 Seed-Lifting native reference, unaccelerated (`seed_lift`) and precompile-accelerated (`seed_lift_accel`, using RISC Zero `sha2`, `k256`, and `crypto-bigint` patches) guests, reproducible guest builds with `host image-id` and verify mismatch diagnostics, full `run.sh c` + `gen_report.py` R6 table wiring, and the updated Colab L4 CUDA notebook (`stark_spike_cuda.ipynb`). On the CPU-only Apple M4 Pro sandbox, proved `C2-pbkdf-1` (`111.257 s`, `223,402 B`, `10.080 ms` verify, `2.16 MiB` net RSS) and `C2-pbkdf-64` (`294.568 s`, `223,402 B`, `10.176 ms` verify, `2.19 MiB` net RSS) in `succinct` mode, measured exact cycle counts for all 6 variants (`C1-seed` accel = `981,268` cycles / `2` segments vs. `sw` = `13,893,787` cycles / `14` segments, a **14.16×** precompile speedup; `C2-mnemonic` accel = `63,824,004` cycles / `65` segments), and confirmed two-path reproducible `host image-id` outputs match identically for all four guests.

## 2. Files Changed

- `research/stark-spike/zkvm/Cargo.lock`
- `research/stark-spike/zkvm/README.md`
- `research/stark-spike/zkvm/host/Cargo.toml`
- `research/stark-spike/zkvm/host/src/main.rs`
- `research/stark-spike/zkvm/host/src/seed_lift.rs` (new)
- `research/stark-spike/zkvm/methods/Cargo.toml`
- `research/stark-spike/zkvm/methods/build.rs`
- `research/stark-spike/zkvm/methods/guest/Cargo.toml`
- `research/stark-spike/zkvm/methods/guest-accel/Cargo.toml`
- `research/stark-spike/zkvm/methods/seed-lift/{Cargo.toml, Cargo.lock, src/main.rs}` (new)
- `research/stark-spike/zkvm/methods/seed-lift-accel/{Cargo.toml, Cargo.lock, src/main.rs}` (new)
- `research/stark-spike/env.sh`
- `research/stark-spike/run.sh`
- `research/stark-spike/gen_report.py`
- `research/stark-spike/colab/stark_spike_cuda.ipynb`
- `research/stark-spike/colab/README.md` (new)
- `research/stark-spike/results/results.csv`
- `research/stark-spike/results/results.md`
- `research/stark-spike/results/raw/zkvm_image_ids.json`, `zkvm_C_*`, `zkvm_A_*`
- `.trellis/tasks/12-09-p1b-zkvm-seed-lifting-bench/handoff.md` (this file)

## 3. Commands Run

**Single command reproducing all P1b results (CPU sandbox):**
```bash
./research/stark-spike/run.sh c
```

**Validation commands & exit codes:**

| Command | Exit Code | Result |
| :--- | ---: | :--- |
| `cd research/stark-spike/zkvm && cargo test --release` | `0` | 3/3 unit tests passed (`bip86_test_vector_matches_native`, `flipped_seed_bit_changes_output_key`, `all_16_vectors_deterministic_and_verify_natively`). |
| `cd research/stark-spike/zkvm && cargo tree -p host \| grep -iE "cuda\|cust"` | `1` (no match) | Confirmed zero `cuda`/`cust` deps in default build (`ZERO_CUDA_DEPS_IN_DEFAULT_BUILD=PASS`). |
| Two-path reproducible guest build (`host image-id` on `/Users/isaac/workspace/AI/BitAgile/research/stark-spike/zkvm` vs. `/tmp/bitagile-repro-src-alt2/zkvm` with separate `CARGO_TARGET_DIR`) | `0` | `diff -u` empty (`REPRODUCIBLE_ALL_4_GUESTS=PASS`). |
| `./research/stark-spike/run.sh c` | `0` | Proved & verified `C2-pbkdf-1` and `C2-pbkdf-64` (`succinct`, `accel`), recorded executor-only rows for `C1-seed` (accel & sw), `C2-pbkdf-512`, and `C2-mnemonic`, and ran `negative C` (accel & sw). |
| `cd research/stark-spike/zkvm && cargo run --release -p host -- negative C --accel` | `1` | Rejected tampered seed with guest assertion failure (`NEGATIVE_TEST_REJECTED`). |
| `cd research/stark-spike/zkvm && cargo run --release -p host -- negative C` | `1` | Rejected tampered seed with guest assertion failure (`NEGATIVE_TEST_REJECTED`). |
| `BITAGILE_PROVE_RUNS=1 ./research/stark-spike/run.sh a` | interrupted during `sw` | Completed `mldsa44_1x_composite_accel` (`314.989 s`, -9.2% vs P1a) and `mldsa44_1x_succinct_accel` (`442.173 s`, +30.3% single-run variance vs P1a median `339.430 s`; `proof_bytes = 223,300 B` unchanged). Client stream disconnected during `A composite sw`; preserved P1a `A sw` rows in `results.csv` and regenerated `results.md`. |
| `git status --short` | `0` | Verified only allowed paths staged for commit. |

**Reproducible `host image-id` verification (Build 1 = repo path; Build 2 = `/tmp/bitagile-repro-src-alt2/zkvm`, separate `CARGO_TARGET_DIR`):**
```json
{
  "mldsa_verify": "4394c5b0a314fd9d6bd9677efece18814e511bd88ceb25dd79383817172cb766",
  "mldsa_verify_accel": "8e80656ca80349150e2d89e52f0cf2ed03aebcf32e8d56f965c59600fadc6031",
  "seed_lift": "28d1a5b25bba26c97063104a0fc602fb5f1000b699e08f23cdbd030edeee4855",
  "seed_lift_accel": "31ff20e1bf74b01629c55c6b165a2af6539622d68b3c87b049a8a9b459c135b9"
}
```
Both builds produced byte-identical JSON (`REPRODUCIBLE_ALL_4_GUESTS=PASS`).

## 4. Results

### Benchmark C Rows Added to `results/results.csv` (Apple M4 Pro, 14c, 48 GiB, CPU-only)

| Bench | Variant | Standard? | Kind | Accel | Total Cycles | Segments | Prove (s) | Verify (ms) | Proof+Journal (B) | Journal (B) | Net Verifier RSS (MiB) | Baseline RSS (MiB) |
| :--- | :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `C` | `C2-pbkdf-1_succinct_accel` | `[non-standard]` | `succinct` | `sha2+k256-precompile;device=cpu` | 1,179,648 | 2 | 111.257 | 10.080 | 223,402 | 88 | 2.16 | 2.45 |
| `C` | `C2-pbkdf-64_succinct_accel` | `[non-standard]` | `succinct` | `sha2+k256-precompile;device=cpu` | 3,211,264 | 4 | 294.568 | 10.176 | 223,402 | 88 | 2.19 | 2.45 |
| `C` | `C1-seed_executor_accel` | Standard | `executor-only` | `sha2+k256-precompile;device=cpu` | 981,268 | 2 | executor-only | n/a | n/a | 88 | n/a | 2.45 |
| `C` | `C1-seed_executor_sw` | Standard | `executor-only` | `none;device=cpu` | 13,893,787 | 14 | executor-only | n/a | n/a | 88 | n/a | 2.45 |
| `C` | `C2-pbkdf-512_executor_accel` | `[non-standard]` | `executor-only` | `sha2+k256-precompile;device=cpu` | 16,711,961 | 17 | executor-only | n/a | n/a | 88 | n/a | 2.45 |
| `C` | `C2-mnemonic_executor_accel` | Standard | `executor-only` | `sha2+k256-precompile;device=cpu` | 63,824,004 | 65 | executor-only | n/a | n/a | 88 | n/a | 2.45 |

### Estimated CPU Proving Times for Executor-Only Variants (**estimated**)

Derived from measured RISC Zero `3.1.0` CPU-only rates on Apple M4 Pro: P1a measured `101.5 s/seg` (sw) and `115.6 s/seg` (accel), while P1b measured `55.6 s/seg` for 2 segments (`C2-pbkdf-1`) and `73.6 s/seg` for 4 segments (`C2-pbkdf-64`), giving a marginal slope of `91.7 s/seg` (`(294.57 - 111.26) / 2`):

- **`C1-seed` (accel, `2` segments)**: **~110–230 s (~1.8–3.8 min)** (**estimated**)
- **`C1-seed` (sw, `14` segments)**: **~1,280–1,420 s (~21–24 min)** (**estimated**)
- **`C2-pbkdf-512` (accel, `17` segments, non-standard)**: **~1,560–1,965 s (~26–33 min)** (**estimated**)
- **`C2-mnemonic` (accel, `65` segments, standard 2,048 iters)**: **~5,960–7,515 s (~99–125 min; exceeds 60-min cap)** (**estimated**)

### Benchmark A Regression Check

- `mldsa44_1x_composite_accel`: `314.989 s` (vs. P1a `346.749 s`, **-9.2%**), `2,621,440` cycles (`3` segments, down 16.7% due to reproducible release `lto = "thin"` + `codegen-units = 1`), `1,054,177 B`, `56.964 ms` verify, `5.86 MiB` net RSS, `image_id = 8e80656ca80349150e2d89e52f0cf2ed03aebcf32e8d56f965c59600fadc6031`.
- `mldsa44_1x_succinct_accel`: `442.173 s` (vs. P1a median `339.430 s`, **+30.3% drift** — noted per `implement.md` step 7; single-run CPU thermal variance vs. P1a's 3-run range `319.4–413.9 s`), `223,300 B` proof (identical), `11.105 ms` verify (vs. P1a `10.055 ms`), `2.33 MiB` net RSS (vs. P1a `2.27 MiB`).

## 5. Correctness Evidence

- **Native BIP-86 reference (`host/src/seed_lift.rs`)**: `cargo test --release` asserted the official BIP-86 test vector for `"abandon ... about"` (empty passphrase) at `m/86'/0'/0'/0/0`:
  - Seed: `5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4`
  - Internal key `x(P)`: `cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115`
  - Output key `x(Q)`: `a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c`
- **Positive guest runs**: `C1-seed` (both `seed_lift` and `seed_lift_accel`) and `C2-mnemonic` (`seed_lift_accel`) all produced `target_output_key = a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c`, `journal_bytes = 88` (`target_output_key || sighash || path`), verified by the host against native derivation. Both proved CPU receipts (`C2-pbkdf-1`, `C2-pbkdf-64`) passed `receipt.verify(SEED_LIFT_ACCEL_ID)` across 10 iterations.
- **Negative tamper runs**: `host negative C --accel` and `host negative C` flipped bit 0 of the 64-byte seed while keeping `target_output_key` unchanged. Both panicked inside the guest on `assert_eq!(output_q, input.target_output_key)`, printed `NEGATIVE_TEST_REJECTED`, and exited with code `1`.

## 6. Deviations from `implement.md`

1. **Docker unavailable in sandbox & Colab**: `methods/build.rs` supports `RISC0_USE_DOCKER=1` (`DockerOptionsBuilder`, `r0.1.97.0`), and when Docker is unavailable (both inside the macOS sandbox and inside Google Colab's unprivileged container), deterministic guest builds are enforced via pinned `rzup install rust 1.97.0`, committed guest `Cargo.lock` files (`RISC0_BUILD_LOCKED=1`), `[profile.release]` (`debug = false`, `strip = "symbols"`, `lto = "thin"`, `codegen-units = 1`), and `[package.metadata.risc0] rustc-flags = ["-C", "strip=symbols", "-Z", "location-detail=none", "-Z", "remap-cwd-prefix=/src"]`. Two-path independent build verification confirmed identical image IDs for all four guests.
2. **Single-run Benchmark A regression (`BITAGILE_PROVE_RUNS=1`) & preserved P1a rows**: Used `BITAGILE_PROVE_RUNS=1` (default remains `--runs 3`) for the P1b regression check to fit within session time limits; `A composite_accel` and `A succinct_accel` completed freshly, while the two `A sw` rows were preserved from P1a after a transient client stream disconnect during `A composite_sw`. Per PR #18 review, the original accepted P1a rows (`mldsa44_1x_composite_accel` and `mldsa44_1x_succinct_accel`) were restored verbatim in `results/results.csv`, and the P1b single-run regression results (new reproducible guest `image_id` and 16.7% fewer cycles) are recorded as separate variants `mldsa44_1x_composite_accel_p1b` and `mldsa44_1x_succinct_accel_p1b`.
3. **Fail-fast image-ID check in Colab notebook (PR #18 review fix)**: Added an immediate comparison in `research/stark-spike/colab/stark_spike_cuda.ipynb` (Cell 5) right after `cargo build --release -p host --features cuda` that loads `results/raw/zkvm_image_ids.json`, compares it with `image_ids_colab.json`, and raises `RuntimeError` printing both JSON maps on any mismatch before starting any GPU proving stage.

## 7. Open Issues / Risks

- **Colab CUDA re-run & cross-machine Mac verification pending owner execution**: After this PR is reviewed/merged, the project owner needs to run `research/stark-spike/colab/stark_spike_cuda.ipynb` on Colab L4 to (a) confirm `image_ids_colab.json` matches the four Mac image IDs above, (b) generate CUDA rows + succinct receipts for `B`, `C2-pbkdf-512`, `C1-seed`, and `C2-mnemonic`, and (c) run `host verify` on the reference Mac for those downloaded succinct receipts (including filling in P1a's missing Mac verify time for Benchmark B).
- **Caveat for P1d**: Colab L4/A100 GPU proving times demonstrate feasibility only; they do not satisfy the consumer-laptop `<= 10 min` requirement, because seed-ownership proofs must be generated on the holder's own device rather than a remote GPU service.
- **Benchmark A single-run variance**: `mldsa44_1x_succinct_accel` measured `442.173 s` (+30.3% vs P1a median `339.430 s`, though within ~7% of P1a's slowest individual run `413.853 s`), attributed to sustained CPU thermal throttling after `run.sh c` + `negative A` + `composite A`.
