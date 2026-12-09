# Handoff: P1a — RISC Zero zkVM ML-DSA-44 Benchmarks (`A`: 1×, `B`: 16×)

## 1. Summary

Built the shared Phase 1 spike harness (`research/stark-spike/{run.sh, env.sh, gen_report.py, .gitignore, results/}`) and a standalone RISC Zero `3.1.0` workspace (`research/stark-spike/zkvm/`) verifying deterministic FIPS 204 `ML-DSA-44` signatures (`ml-dsa 0.1.2` on both host and guest) in both pure-software (`none`) and precompile-accelerated (`keccak+sha2-precompile`) modes. On Apple M4 Pro (CPU proving under sandbox where Metal IOKit is blocked), Benchmark A (`n = 1`) proves in `339.4 s` (`succinct`, accel) / `617.9 s` (`succinct`, sw), verifies in `10.05–10.37 ms` with `2.27–2.31 MiB` net verifier RSS and `223,300 B` proof+journal (`222,668 B` seal + `37 B` journal), while Benchmark B (`n = 16`, `40` segments accel / `92` segments sw) exceeds the 60-minute (`3,600 s`) CPU proving cap and is recorded as `timeout(>3600s)` per `design.md §3.7`. RISC Zero `3.1.0` also rejects `hashfn="sha-256"` (`ProverOpts` panics), forcing `poseidon2` commitments across all receipt kinds.

## 2. Files changed

- `research/stark-spike/.gitignore`
- `research/stark-spike/env.sh`
- `research/stark-spike/run.sh`
- `research/stark-spike/gen_report.py`
- `research/stark-spike/zkvm/.gitignore` (tracks `Cargo.lock` files for reproducible builds)
- `research/stark-spike/zkvm/Cargo.toml`
- `research/stark-spike/zkvm/Cargo.lock`
- `research/stark-spike/zkvm/README.md`
- `research/stark-spike/zkvm/host/Cargo.toml`
- `research/stark-spike/zkvm/host/src/main.rs`
- `research/stark-spike/zkvm/host/src/vectors.rs`
- `research/stark-spike/zkvm/methods/Cargo.toml`
- `research/stark-spike/zkvm/methods/build.rs`
- `research/stark-spike/zkvm/methods/src/lib.rs`
- `research/stark-spike/zkvm/methods/guest/Cargo.toml`
- `research/stark-spike/zkvm/methods/guest/Cargo.lock`
- `research/stark-spike/zkvm/methods/guest/src/main.rs`
- `research/stark-spike/zkvm/methods/guest-accel/Cargo.toml`
- `research/stark-spike/zkvm/methods/guest-accel/Cargo.lock`
- `research/stark-spike/zkvm/methods/guest-accel/src/main.rs`
- `research/stark-spike/zkvm/vendor/keccak-risc0/Cargo.toml`
- `research/stark-spike/zkvm/vendor/keccak-risc0/src/lib.rs`
- `research/stark-spike/results/results.csv` (added 4 `A` rows and 4 `B` rows)
- `research/stark-spike/results/results.md`
- `research/stark-spike/results/raw/zkvm_*` (executor JSON, prove/verify JSON, `/usr/bin/time -l` RSS logs, negative tamper logs)
- `.trellis/tasks/12-09-p1a-zkvm-pq-sig-bench/handoff.md`

## 3. Commands run

Single entry-point commands reproducing all `P1a` results:

```bash
./research/stark-spike/run.sh a && ./research/stark-spike/run.sh b
```

Validation commands and observed exit codes:

| Command | Exit Code |
| :--- | ---: |
| `cd research/stark-spike/zkvm && cargo test --release` | `0` (`all_16_vectors_deterministic_and_verify_natively` passed) |
| `./research/stark-spike/run.sh c` | `0` (prints `not implemented (P1b)`) |
| `./research/stark-spike/run.sh a` | `0` (all 4 `A` rows written to `results/results.csv` & `results/results.md`) |
| `./research/stark-spike/run.sh b` | `0` (executor + negative tamper checks passed; `B` proving hit 60-min `3,600 s` cap per `design.md §3.7`) |
| `host negative A` (both `sw` and `--accel --prove-receipt`) | `1` (non-zero, `NEGATIVE_TEST_REJECTED`) |
| `host negative B` (both `sw` and `--accel`) | `1` (non-zero, `NEGATIVE_TEST_REJECTED`) |
| `git status --short` | `0` (only allowed P1a/P1c paths changed) |

## 4. Results

All 8 `P1a` rows added to `research/stark-spike/results/results.csv` (hardware: `Apple M4 Pro (14c, 48GiB)`, OS: `macOS 26.7.4 (arm64)`, CPU-only proving via `r0vm 3.1.0` IPC under sandbox where Metal IOKit is unavailable, `hash_in_commitments=poseidon2`, claimed security: `97.14` bits toy-model / `74.88` strict-conjectured / `41.57` proven per `risc0-zkvm@3.1.0:src/host/server/prove/tests.rs:1100-1134`, FRI params: `field=BabyBear(ext=4);blowup=4(INV_RATE);fold=16(FRI_FOLD);queries=50(QUERIES)` per `risc0-zkp@3.0.6:src/lib.rs:40-51`):

| `bench_id` | `variant` | `proof_kind` | `n_items` | `cycles_or_rows` | `prove_s` | `verify_ms` | `proof_bytes` (seal / journal) | `verifier_peak_rss_mib` (net / base) | `accelerators` |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `A` | `mldsa44_1x_composite_sw` | `composite` | 1 | 6,291,456 (5,580,925 user, 6 seg) | 608.7510 (1 run) | 81.1829 | 1,688,390 (1,687,080 / 37) | 6.61 / 2.39 | `none` |
| `A` | `mldsa44_1x_succinct_sw` | `succinct` | 1 | 6,291,456 (5,580,925 user, 6 seg) | 617.9206 (1 run) | 10.3737 | 223,300 (222,668 / 37) | 2.31 / 2.39 | `none` |
| `A` | `mldsa44_1x_composite_accel` | `composite` | 1 | 3,145,728 (2,379,692 user, 3 seg) | 346.7490 (med 3) | 49.7913 | 1,067,425 (1,066,208 / 37) | 5.23 / 2.39 | `keccak+sha2-precompile` |
| `A` | `mldsa44_1x_succinct_accel` | `succinct` | 1 | 3,145,728 (2,379,692 user, 3 seg) | 339.4304 (med 3) | 10.0547 | 223,300 (222,668 / 37) | 2.27 / 2.39 | `keccak+sha2-precompile` |
| `B` | `mldsa44_16x_composite_accel` | `composite` | 16 | 37,985,053 (40 seg) | `timeout(>3600s)` | `n/a` | `n/a` (journal 517) | `n/a` / 2.47 | `keccak+sha2-precompile` |
| `B` | `mldsa44_16x_succinct_accel` | `succinct` | 16 | 37,985,053 (40 seg) | `timeout(>3600s)` | `n/a` | `n/a` (journal 517) | `n/a` / 2.47 | `keccak+sha2-precompile` |
| `B` | `mldsa44_16x_composite_sw` | `composite` | 16 | 89,233,448 (92 seg) | `timeout(>3600s)` | `n/a` | `n/a` (journal 517) | `n/a` / 2.47 | `none` |
| `B` | `mldsa44_16x_succinct_sw` | `succinct` | 16 | 89,233,448 (92 seg) | `timeout(>3600s)` | `n/a` | `n/a` (journal 517) | `n/a` / 2.47 | `none` |

### Derived Metric Context (`PRD R6`)

- Native `0xc2` ML-DSA-44 witness baseline: `3,732 B / input` (`1,312 B` pubkey + `2,420 B` sig; `59,712 B` for 16 inputs).
- Because Benchmark B timed out at the 60-minute CPU cap, its `proof_bytes / 16` cell in `results/results.md` is reported as `n/a (timeout(>3600s))`. Note as a structural bound from Benchmark A that RISC Zero `succinct` seal size is constant (`222,668 B` independent of segment count), so a 16-input `succinct` receipt would total `~223,780 B` (`~13,986 B / input`, `+274.8%` overhead vs. native `3,732 B / input`, and `3.41x` over Spec 03's `65,536 B` cap).

## 5. Correctness evidence

- **Deterministic host native check**: `cargo test --release` in `research/stark-spike/zkvm` verified all 16 deterministic FIPS 204 `ML-DSA-44` vectors generated from `SHA256("bitagile-spike-A" || i)` and `SHA256("bitagile-spike-msg" || i)` natively via `ml-dsa 0.1.2`.
- **Positive runs**: Every `execute`, `prove`, and `verify` invocation asserts `journal.n == n`, exact equality of all `n` `SHA256(pk_i || msg_i)` digests against host-computed `expected_hashes`, `journal.all_valid == true`, and cryptographic `Receipt::verify(IMAGE_ID)`. All 4 Benchmark A receipts passed 10/10 in-process verifications; both Benchmark B `sw` and `accel` executor runs passed with `all_valid == true` and `journal_bytes = 517`.
- **Negative tamper runs (`PRD R5`)**: Flipping bit 0 of `sig_0` (`sig[0] ^= 0x01`) caused the guest to commit `all_valid == false` while keeping `n` and all `SHA256(pk_i || msg_i)` intact; the host detected `all_valid == false`, logged `NEGATIVE_TEST_REJECTED`, and exited with status `1` across all 4 modes:
  - `results/raw/zkvm_A_sw_neg.err`: `NEGATIVE_TEST_REJECTED bench=A n=1 accel=none proved=false all_valid=false (tampered sig_0 detected)`
  - `results/raw/zkvm_A_accel_neg.err`: `NEGATIVE_TEST_REJECTED bench=A n=1 accel=keccak+sha2-precompile proved=true all_valid=false (tampered sig_0 detected)` (verified on a real proven `CompositeReceipt`)
  - `results/raw/zkvm_B_sw_neg.err`: `NEGATIVE_TEST_REJECTED bench=B n=16 accel=none proved=false all_valid=false (tampered sig_0 detected)`
  - `results/raw/zkvm_B_accel_neg.err`: `NEGATIVE_TEST_REJECTED bench=B n=16 accel=keccak+sha2-precompile proved=false all_valid=false (tampered sig_0 detected)`

## 6. Deviations from implement.md

- **Prebuilt `r0vm 3.1.0` IPC prover instead of compiling `risc0-zkvm` with `features = ["prove"]`**: Building `risc0-build-kernel` locally on macOS without full Xcode Metal command-line tools fails with `xcrun: error: unable to find utility "metal"`. Using `risc0-zkvm`'s default `client` feature (`ExternalProver` IPC to `rzup`-installed `r0vm 3.1.0`) avoids the Metal shader compiler dependency while still proving on CPU under the macOS sandbox (`~10.3 kHz` throughput, matching RISC Zero v3.1 CPU performance).
- **Benchmark B (`n = 16`) hit the 60-minute CPU cap (`design.md §3.7`)**: At `~101.5 s / segment` (sw) and `~115.6 s / segment` (accel including Keccak coprocessor), 40 accelerated segments (`~77 min`) and 92 software segments (`~155 min`) both exceed `3,600 s` on CPU. Per `design.md §3.7`, all 4 `B` rows are recorded with `timeout(>3600s)` and exact executor cycle counts rather than silently dropped.
- **Added `host compress` subcommand**: Allows `run.sh b` to compress an already-proven `CompositeReceipt` into a `SuccinctReceipt` via `Prover::compress` without duplicating 40–92 segments of proving when `composite` finishes within the cap.
- **`CARGO_TARGET_DIR` defaults to `/tmp/bitagile-zkvm-target` in `run.sh`**: Keeps build artifacts and transient `> 1 MB` receipt files out of the repository tree.

## 7. Open issues / risks

1. **RISC Zero `3.1.0` forbids `sha-256` commitments**: Calling `ProverOpts::composite().with_hashfn("sha-256")` panics (`supported hashfn values are: "poseidon2"`). Satisfying Spec 03 §2.1's no-algebraic-hash rule is not possible out-of-the-box in RISC Zero v3.1.0.
2. **Proof size (`223,300 B` succinct) and verify latency (`10.05 ms`) exceed Spec 03 / Spec 02 caps**: Even for a single signature (`n = 1`), the constant-size `succinct` receipt is `3.41x` larger than `MAX_STARK_PROOF_BYTES` (`65,536 B`) and `2.51x` slower than the `4.0 ms` verify budget, though net verifier peak RSS (`2.27–2.31 MiB`) does fit within the `4.0 MiB` memory cap.
3. **CPU proving latency for 16-input ML-DSA-44 aggregation exceeds 60 minutes**: Even with RISC Zero's Keccak STARK coprocessor and SHA-256 precompile (`2.35x` cycle reduction from `89.2M` to `38.0M` cycles), proving 16 ML-DSA-44 verifications on CPU exceeds 1 hour on an Apple M4 Pro (14-core).
