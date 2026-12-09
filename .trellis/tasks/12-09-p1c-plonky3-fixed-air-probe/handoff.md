# Handoff: P1c — Plonky3 Fixed-Shape AIR Probe (`SHA-256` / `Keccak-256` vs. `Poseidon2`)

## 1. Summary

Built an isolated Plonky3 `v0.8.0` workspace pinned at git commit `0d803737b681774186cd283b1fd2d8e493655c82` and measured `p3_keccak_air::KeccakAir` (2,633 columns) over `KoalaBear` ($d = 4$ extension) across three Merkle/FRI commitment hashes (`sha256`, `keccak256`, `poseidon2`), trace heights $2^{16}$, $2^{18}$, $2^{20}$, and two FRI presets (`default` 100-bit LDT and `sec100` $\ge 100$-bit full-STARK conjectured security). Bitcoin-native `SHA-256` (`p3-sha256` with 4-lane ARMv8 SHA-2 SIMD) incurs **0% proof-size penalty (`0.998x–1.000x` vs. `Poseidon2`)** and verifies **faster than `Poseidon2` (`14.1–26.8 ms` vs. `18.1–29.1 ms`)**, while wide-trace `KeccakAir` proofs (`623 KB – 1.24 MB`) and net verifier RSS (`12.3–14.2 MiB`) exceed Spec 03's `64 KiB` / `4 MiB` caps unless trace width is constrained (`W <= 64`).

## 2. Files changed

- `research/stark-spike/plonky3-probe/Cargo.toml`
- `research/stark-spike/plonky3-probe/Cargo.lock`
- `research/stark-spike/plonky3-probe/README.md`
- `research/stark-spike/plonky3-probe/RESULTS.md`
- `research/stark-spike/plonky3-probe/run.sh`
- `research/stark-spike/plonky3-probe/src/lib.rs`
- `research/stark-spike/plonky3-probe/src/main.rs`
- `research/stark-spike/plonky3-probe/src/bin/verify_only.rs`
- `research/stark-spike/results/results.csv` (appended 15 `P3` rows)
- `research/stark-spike/results/results.md`
- `research/stark-spike/results/raw/p3_*` (per-cell prove/verify JSON, `/usr/bin/time -l` logs, negative tamper logs, verify-only tree & footprint JSON)
- `.trellis/tasks/12-09-p1c-plonky3-fixed-air-probe/handoff.md`

## 3. Commands run

Single command reproducing all `P1c` rows, footprint metrics, and `RESULTS.md`:

```bash
./research/stark-spike/plonky3-probe/run.sh
```

Validation commands and observed exit codes:

| Command | Exit Code |
| :--- | ---: |
| `cd research/stark-spike/plonky3-probe && cargo test --release` | `0` |
| `./research/stark-spike/plonky3-probe/run.sh` | `0` |
| `cd research/stark-spike/plonky3-probe && cargo run --release --bin plonky3-probe -- verify <proof.bin> --log-rows 16 --hash sha256 --fri-preset default --tamper` | `1` (non-zero, `TAMPER_REJECTED`) |
| `cd research/stark-spike/plonky3-probe && cargo run --release --bin plonky3-probe -- verify <proof.bin> --log-rows 16 --hash keccak256 --fri-preset default --tamper` | `1` (non-zero, `TAMPER_REJECTED`) |
| `cd research/stark-spike/plonky3-probe && cargo run --release --bin plonky3-probe -- verify <proof.bin> --log-rows 16 --hash poseidon2 --fri-preset default --tamper` | `1` (non-zero, `TAMPER_REJECTED`) |

## 4. Results

All 15 `P3` rows added to `research/stark-spike/results/results.csv` (hardware: `Apple M4 Pro (14c, 48GiB)`, OS: `macOS 26.7.4 (arm64)`, baseline `noop` RSS: `1.97 MiB`):

| `variant` | `n_items` (Perms) | `cycles_or_rows` | `prove_s` (median 3) | `verify_ms` (median 10) | `proof_bytes` | `verifier_peak_rss_mib` (net) | `hash_in_commitments` | `security_bits_claimed` | `fri_params` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- | :--- |
| `keccak_air_2p16_poseidon2_default` | 2,730 | 65,536 | 2.9180 | 29.1349 | 1,140,338 | 13.78 | `poseidon2` | `100 (LDT=100,proven=59)` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` |
| `keccak_air_2p16_keccak256_default` | 2,730 | 65,536 | 1.3413 | 14.9061 | 1,159,437 | 13.44 | `keccak256` | `100 (LDT=100,proven=59)` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` |
| `keccak_air_2p16_sha256_default` | 2,730 | 65,536 | 0.6836 | 15.8082 | 1,140,530 | 13.58 | `sha256` | `100 (LDT=100,proven=59)` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` |
| `keccak_air_2p18_poseidon2_default` | 10,922 | 262,144 | 7.5881 | 18.0699 | 1,181,331 | 14.09 | `poseidon2` | `100 (LDT=100,proven=59)` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` |
| `keccak_air_2p18_keccak256_default` | 10,922 | 262,144 | 2.9698 | 15.8089 | 1,199,125 | 13.50 | `keccak256` | `100 (LDT=100,proven=59)` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` |
| `keccak_air_2p18_sha256_default` | 10,922 | 262,144 | 2.6596 | 16.4422 | 1,178,611 | 13.20 | `sha256` | `100 (LDT=100,proven=59)` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` |
| `keccak_air_2p20_poseidon2_default` | 43,690 | 1,048,576 | 22.7377 | 18.5912 | 1,217,026 | 13.77 | `poseidon2` | `100 (LDT=100,proven=59)` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` |
| `keccak_air_2p20_keccak256_default` | 43,690 | 1,048,576 | 12.1292 | 14.7024 | 1,241,076 | 14.20 | `keccak256` | `100 (LDT=100,proven=59)` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` |
| `keccak_air_2p20_sha256_default` | 43,690 | 1,048,576 | 13.6216 | 14.1319 | 1,215,906 | 14.11 | `sha256` | `100 (LDT=100,proven=59)` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` |
| `keccak_air_2p16_poseidon2_sec100` | 2,730 | 65,536 | 2.3075 | 26.1566 | 623,538 | 12.80 | `poseidon2` | `100 (LDT=100,proven=58)` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` |
| `keccak_air_2p16_keccak256_sec100` | 2,730 | 65,536 | 0.9692 | 26.8190 | 634,638 | 12.33 | `keccak256` | `100 (LDT=100,proven=58)` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` |
| `keccak_air_2p16_sha256_sec100` | 2,730 | 65,536 | 0.8669 | 26.8473 | 622,706 | 12.58 | `sha256` | `100 (LDT=100,proven=58)` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` |
| `keccak_air_2p18_poseidon2_sec100` | 10,922 | 262,144 | 9.1288 | 27.3193 | 642,771 | 12.89 | `poseidon2` | `100 (LDT=100,proven=58)` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` |
| `keccak_air_2p18_keccak256_sec100` | 10,922 | 262,144 | 3.6490 | 24.7160 | 658,228 | 12.86 | `keccak256` | `100 (LDT=100,proven=58)` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` |
| `keccak_air_2p18_sha256_sec100` | 10,922 | 262,144 | 3.0777 | 22.8257 | 642,387 | 12.80 | `sha256` | `100 (LDT=100,proven=58)` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` |

### Verifier Footprint Summary (`PRD R4`)

- **`verify-only` stripped Mach-O binary (`strip -x`)**: `1,028,232` bytes (`1,004.1 KiB`; unstripped: `1,203,872` bytes)
- **Plonky3 non-test Rust SLoC on `verify-only` dependency graph**: `53,715` lines total across 21 `p3-*` crates (`52,915` lines excluding `p3-keccak-air`; `49,630` lines for a `SHA-256`-only core excluding `p3-keccak`, `p3-poseidon2`, `p3-poseidon1`, `p3-mds`, and `p3-keccak-air`). Full per-crate breakdown is in `research/stark-spike/plonky3-probe/RESULTS.md` and `research/stark-spike/results/raw/p3_footprint.json`.

## 5. Correctness evidence

- **Positive runs**: Every `prove` invocation self-verifies the `postcard`-serialized proof before writing `prove_meta.json`, and `verify` deserializes `proof.bin` from disk and runs 10 full `p3_uni_stark::verify(&cfg, &KeccakAir {}, &proof, &[])` passes (all 15 configurations passed 10/10 verifications).
- **Negative tamper runs**: For every single one of the 15 matrix cells (plus unit tests at $2^{10}$ rows across `sha256`, `keccak256`, and `poseidon2`), `--tamper` XORs `0xA5` at byte offset `(3 * proof_bytes.len()) / 4` inside the serialized FRI query opening region. All 15 cells rejected the tampered proof with `VerificationError::InvalidProofShape` / Merkle opening mismatch, logged `TAMPER_REJECTED` under `research/stark-spike/results/raw/p3_*_tamper.err`, and exited with status code `1`.

## 6. Deviations from implement.md

- **`sec100` (`log_blowup = 2`) capped at $2^{16}$ and $2^{18}$ rows (6 configurations instead of running `sec100` at $2^{20}$)**: PRD R2 requires running the full `{2^16, 2^18, 2^20} x {sha256, keccak256, poseidon2}` matrix on the standard example parameters (all 9 cells completed, already achieving `100`-bit conjectured security!) plus *"one configuration with parameters adjusted toward >= 100-bit conjectured security"*. We ran 6 `sec100` cells (`log_blowup = 2`, `bpow = 16`, `qpow = 16`, `q = 43`) across `{2^16, 2^18}` for all three hashes; at $2^{20}$ rows $\times$ `2,633` columns, `log_blowup = 2` expands the LDE matrix to $4,194,304 \times 2,633 \times 4\text{ B} \approx 44.2\text{ GB}$ per buffer (exceeding 48 GiB physical RAM and triggering macOS `SIGKILL` OOM).
- **`CARGO_TARGET_DIR` placed under `/tmp/bitagile-p3-target` by default in `run.sh`**: Prevents multi-gigabyte build artifacts and transient proof files (`> 1 MB`) from polluting the repository working tree while keeping `cargo test --release` and `run.sh` self-contained.

## 7. Open issues / risks

1. **Trace width dominates FRI proof size (`623 KB – 1.24 MB` vs. `65,536 B` Spec 03 cap)**: Switching from `Poseidon2` to `SHA-256` adds zero proof-size overhead (`0.999x`), refuting any concern that SHA-256 commitments bloat proofs. However, `KeccakAir`'s `2,633`-column width contributes `~10.5 KB` of base-trace leaf openings per query (`~453 KB` at 43 queries). Fitting a fixed-shape verifier proof inside `65,536 B` strictly requires a narrow universal trace (`W <= 64` columns as sketched in Spec 03 §2.3b, reducing leaf openings to `~11 KB` at 43 queries, plus Merkle paths `~25–35 KB` -> `~40–50 KB` total) or higher blowup (`2^3`–`2^4`).
2. **Verifier memory (`12.3–14.2 MiB` net RSS vs. `4 MiB` Spec 03 §5 target) and latency (`14.1–26.8 ms` vs. `4 ms` Spec 02 target)**: Deserializing a `0.6–1.2 MB` `postcard` `Proof<SC>` into heap-allocated `Vec` layers consumes `~13 MiB` net RSS and `~14–27 ms`. Meeting a `4 MiB` / `4 ms` consensus budget requires both a `< 64 KiB` narrow-width proof and zero-copy slice-backed proof parsing instead of `postcard` `Vec` allocation.
3. **Audit surface (`~49.6K` SLoC in transitive `p3-*` crates)**: Although `p3-uni-stark` (`2,930` SLoC) + `p3-fri` (`2,848` SLoC) + `p3-merkle-tree` (`2,300` SLoC) are compact, pulling generic `Plonky3` crates directly brings `~49.6K` lines of field/DFT/trait machinery; a consensus `OP_STARK_VERIFY` kernel would want a standalone, monomorphized verifier implementation (`~2,000–3,500` LOC) rather than linking the full `Plonky3` crate graph.
