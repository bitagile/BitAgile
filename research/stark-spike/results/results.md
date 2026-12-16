# Phase 1 STARK Feasibility Spike — Measured Results

Generated automatically from `results/results.csv` by `gen_report.py`.
- `verifier_peak_rss_mib` reports **net** verifier peak RSS above the `noop` baseline (`raw_peak_rss_mib - verifier_baseline_rss_mib`); raw RSS is also logged in `notes`.
- Rows from different prover devices (`cpu`, `cuda`, `metal`) are kept strictly separate with their exact hardware/GPU model recorded.
- Spec 03 / Spec 02 reference targets: `MAX_STARK_PROOF_BYTES = 65,536 B`, verify time `<= 4.0 ms`, verifier memory `<= 4.0 MiB`, Seed-Lifting laptop prove `<= 600 s` (10 min).

## 1. RISC Zero zkVM Benchmarks (`A`: 1x ML-DSA-44, `B`: 16x ML-DSA-44, `C`: Seed-Lifting)

| Bench | Variant | Device | Hardware / GPU | Kind | Accel | Items | Total Cycles | Prove (s) | Verify (ms) | Proof+Journal (B) | Journal (B) | Net Verifier RSS (MiB) | Baseline RSS (MiB) | Hash | Claimed Sec (bits) |
| :--- | :--- | :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- |
| `A` | `mldsa44_1x_composite_sw` | `cpu` | Apple M4 Pro (14c, 48GiB) | `composite` | `none` | 1 | 6,291,456 | 608.751 | 81.183 | 1,688,390 | 37 | 6.61 | 2.39 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `A` | `mldsa44_1x_succinct_sw` | `cpu` | Apple M4 Pro (14c, 48GiB) | `succinct` | `none` | 1 | 6,291,456 | 617.921 | 10.374 | 223,300 | 37 | 2.31 | 2.39 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `A` | `mldsa44_1x_composite_accel` | `cpu` | Apple M4 Pro (14c, 48GiB) | `composite` | `keccak+sha2-precompile` | 1 | 3,145,728 | 346.749 | 49.791 | 1,067,425 | 37 | 5.23 | 2.39 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `A` | `mldsa44_1x_succinct_accel` | `cpu` | Apple M4 Pro (14c, 48GiB) | `succinct` | `keccak+sha2-precompile` | 1 | 3,145,728 | 339.430 | 10.055 | 223,300 | 37 | 2.27 | 2.39 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `A` | `mldsa44_1x_composite_accel_p1b` | `cpu` | Apple M4 Pro (14c, 48GiB) | `composite` | `keccak+sha2-precompile;device=cpu` | 1 | 2,621,440 | 314.989 | 56.964 | 1,054,177 | 37 | 5.86 | 2.45 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `A` | `mldsa44_1x_succinct_accel_p1b` | `cpu` | Apple M4 Pro (14c, 48GiB) | `succinct` | `keccak+sha2-precompile;device=cpu` | 1 | 2,621,440 | 442.173 | 11.105 | 223,300 | 37 | 2.33 | 2.45 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `B` | `mldsa44_16x_composite_accel` | `cpu` | Apple M4 Pro (14c, 48GiB) | `composite` | `keccak+sha2-precompile` | 16 | 37,985,053 | timeout(>3600s) | n/a | n/a | 517 | n/a | 2.47 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `B` | `mldsa44_16x_succinct_accel` | `cpu` | Apple M4 Pro (14c, 48GiB) | `succinct` | `keccak+sha2-precompile` | 16 | 37,985,053 | timeout(>3600s) | n/a | n/a | 517 | n/a | 2.47 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `B` | `mldsa44_16x_composite_sw` | `cpu` | Apple M4 Pro (14c, 48GiB) | `composite` | `none` | 16 | 89,233,448 | timeout(>3600s) | n/a | n/a | 517 | n/a | 2.47 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `B` | `mldsa44_16x_succinct_sw` | `cpu` | Apple M4 Pro (14c, 48GiB) | `succinct` | `none` | 16 | 89,233,448 | timeout(>3600s) | n/a | n/a | 517 | n/a | 2.47 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `B` | `mldsa44_16x_composite_accel_cuda` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `composite` | `keccak+sha2-precompile+cuda` | 16 | 41,943,040 | 113.333 | 1170.663 | 11,478,927 | 517 | 25.57 | 12.12 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `B` | `mldsa44_16x_succinct_accel_cuda` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `succinct` | `keccak+sha2-precompile+cuda` | 16 | 41,943,040 | 154.553 | 23.088 | 224,260 | 517 | 2.88 | 12.12 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `B` | `mldsa44_16x_composite_sw_cuda` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `composite` | `cuda` | 16 | 96,468,992 | 243.899 | 2635.673 | 25,886,826 | 517 | 52.25 | 12.12 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `B` | `mldsa44_16x_succinct_sw_cuda` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `succinct` | `cuda` | 16 | 96,468,992 | 337.860 | 23.017 | 224,260 | 517 | 2.75 | 12.12 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `C` | `C2-pbkdf-1_succinct_accel` | `cpu` | Apple M4 Pro (14c, 48GiB) | `succinct` | `sha2+k256-precompile;device=cpu` | 1 | 1,179,648 | 111.257 | 10.080 | 223,402 | 88 | 2.16 | 2.45 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `C` | `C2-pbkdf-64_succinct_accel` | `cpu` | Apple M4 Pro (14c, 48GiB) | `succinct` | `sha2+k256-precompile;device=cpu` | 1 | 3,211,264 | 294.568 | 10.176 | 223,402 | 88 | 2.19 | 2.45 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `C` | `C1-seed_executor_accel` | `cpu` | Apple M4 Pro (14c, 48GiB) | `executor-only` | `sha2+k256-precompile;device=cpu` | 1 | 981,268 | executor-only | n/a | n/a | 88 | n/a | 2.45 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `C` | `C1-seed_executor_sw` | `cpu` | Apple M4 Pro (14c, 48GiB) | `executor-only` | `none;device=cpu` | 1 | 13,893,787 | executor-only | n/a | n/a | 88 | n/a | 2.45 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `C` | `C2-pbkdf-512_executor_accel` | `cpu` | Apple M4 Pro (14c, 48GiB) | `executor-only` | `sha2+k256-precompile;device=cpu` | 1 | 16,711,961 | executor-only | n/a | n/a | 88 | n/a | 2.45 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `C` | `C2-mnemonic_executor_accel` | `cpu` | Apple M4 Pro (14c, 48GiB) | `executor-only` | `sha2+k256-precompile;device=cpu` | 1 | 63,824,004 | executor-only | n/a | n/a | 88 | n/a | 2.45 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `B` | `mldsa44_16x_composite_accel_cuda_repro` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `composite` | `keccak+sha2-precompile;device=cuda` | 16 | 38,797,312 | 104.351 | 1078.572 | 10,634,829 | 517 | 25.50 | 12.00 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `B` | `mldsa44_16x_succinct_accel_cuda_repro` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `succinct` | `keccak+sha2-precompile;device=cuda` | 16 | 38,797,312 | 142.245 | 23.163 | 224,260 | 517 | 4.42 | 12.00 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `B` | `mldsa44_16x_composite_sw_cuda_repro` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `composite` | `none;device=cuda` | 16 | 92,536,832 | 233.035 | 2556.752 | 25,017,256 | 517 | 52.25 | 12.00 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `B` | `mldsa44_16x_succinct_sw_cuda_repro` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `succinct` | `none;device=cuda` | 16 | 92,536,832 | 322.978 | 23.147 | 224,260 | 517 | 4.47 | 12.00 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `C` | `C2-pbkdf-512_succinct_accel_cuda` | `cuda` | Intel\(R\)\ Xeon\(R\)\ CPU\ @\ 2.20GHz\ \(12c\,\ 52GiB\)\ +\ NVIDIA\ L4\ \(23034\ MiB\) | `succinct` | `sha2+k256-precompile;device=cuda` | 1 | 17,825,792 | 61.148 | 23.160 | 223,402 | 88 | 4.84 | 12.12 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `C` | `C1-seed_succinct_accel_cuda` | `cuda` | Intel\(R\)\ Xeon\(R\)\ CPU\ @\ 2.20GHz\ \(12c\,\ 52GiB\)\ +\ NVIDIA\ L4\ \(23034\ MiB\) | `succinct` | `sha2+k256-precompile;device=cuda` | 1 | 1,114,112 | 5.046 | 23.058 | 223,402 | 88 | 5.00 | 12.00 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `C` | `C2-mnemonic_succinct_accel_cuda` | `cuda` | Intel\(R\)\ Xeon\(R\)\ CPU\ @\ 2.20GHz\ \(12c\,\ 52GiB\)\ +\ NVIDIA\ L4\ \(23034\ MiB\) | `succinct` | `sha2+k256-precompile;device=cuda` | 1 | 67,633,152 | 232.635 | 23.200 | 223,402 | 88 | 5.09 | 12.12 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |
| `C` | `C1-seed_succinct_accel_metal` | `metal` | Apple M4 Pro (14c, 48GiB) + Apple M4 Pro (20-core Metal) | `succinct` | `sha2+k256-precompile;device=metal` | 1 | 1,114,112 | 149.270 | 11.143 | 223,402 | 88 | 2.39 | 6.92 | `poseidon2` | 97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134) |

### Derived Metric for Benchmark B (`n = 16` Cross-Input Aggregation vs. Native `0xc2` ML-DSA-44)

Native `0xc2` ML-DSA-44 witness baseline: **3,732 B / input** (`1,312 B` pubkey + `2,420 B` signature; `16 x 3,732 B = 59,712 B` total, excluding script/control block).

| Variant | Device | Hardware / GPU | Proof Kind | Accelerators | Total `proof_bytes` (B) | Amortized `proof_bytes / 16` (B/input) | Native `0xc2` (B/input) | Delta vs. Native (%) | Fits 64 KiB Cap? |
| :--- | :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| `mldsa44_16x_composite_accel` | `cpu` | Apple M4 Pro (14c, 48GiB) | `composite` | `keccak+sha2-precompile` | n/a | n/a | 3,732 | n/a (timeout(>3600s)) | n/a |
| `mldsa44_16x_succinct_accel` | `cpu` | Apple M4 Pro (14c, 48GiB) | `succinct` | `keccak+sha2-precompile` | n/a | n/a | 3,732 | n/a (timeout(>3600s)) | n/a |
| `mldsa44_16x_composite_sw` | `cpu` | Apple M4 Pro (14c, 48GiB) | `composite` | `none` | n/a | n/a | 3,732 | n/a (timeout(>3600s)) | n/a |
| `mldsa44_16x_succinct_sw` | `cpu` | Apple M4 Pro (14c, 48GiB) | `succinct` | `none` | n/a | n/a | 3,732 | n/a (timeout(>3600s)) | n/a |
| `mldsa44_16x_composite_accel_cuda` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `composite` | `keccak+sha2-precompile+cuda` | 11,478,927 | 717,432.9 | 3,732 | -19123.82% (overhead) | No (175.15x cap) |
| `mldsa44_16x_succinct_accel_cuda` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `succinct` | `keccak+sha2-precompile+cuda` | 224,260 | 14,016.2 | 3,732 | -275.57% (overhead) | No (3.42x cap) |
| `mldsa44_16x_composite_sw_cuda` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `composite` | `cuda` | 25,886,826 | 1,617,926.6 | 3,732 | -43252.80% (overhead) | No (395.00x cap) |
| `mldsa44_16x_succinct_sw_cuda` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `succinct` | `cuda` | 224,260 | 14,016.2 | 3,732 | -275.57% (overhead) | No (3.42x cap) |
| `mldsa44_16x_composite_accel_cuda_repro` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `composite` | `keccak+sha2-precompile;device=cuda` | 10,634,829 | 664,676.8 | 3,732 | -17710.20% (overhead) | No (162.27x cap) |
| `mldsa44_16x_succinct_accel_cuda_repro` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `succinct` | `keccak+sha2-precompile;device=cuda` | 224,260 | 14,016.2 | 3,732 | -275.57% (overhead) | No (3.42x cap) |
| `mldsa44_16x_composite_sw_cuda_repro` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `composite` | `none;device=cuda` | 25,017,256 | 1,563,578.5 | 3,732 | -41796.53% (overhead) | No (381.73x cap) |
| `mldsa44_16x_succinct_sw_cuda_repro` | `cuda` | Intel(R) Xeon(R) CPU @ 2.20GHz (12c, 52GiB) + NVIDIA L4 (23034 MiB) | `succinct` | `none;device=cuda` | 224,260 | 14,016.2 | 3,732 | -275.57% (overhead) | No (3.42x cap) |

### R6 Comparison Table for Benchmark C (Seed-Lifting vs. Prior Art & Spec 02 / Spec 03 Targets)

Non-standard PBKDF2 iteration variants (`C2-pbkdf-1`, `C2-pbkdf-64`, `C2-pbkdf-512`) are marked `[non-standard]` and measure scaling only (standard BIP-39 requires 2,048 iterations).

| Benchmark / Reference | Standard? | Device / Hardware | Cycles | Segments | Prove (s) | Verify (ms) | Proof (B) | Net Verifier RSS (MiB) | Fits 64 KiB Cap? | Fits <= 4 ms Verify? |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- |
| `C2-pbkdf-1_succinct_accel` | [non-standard] | `cpu` (Apple M4 Pro (14c, 48GiB)) | 1,179,648 | 2 | 111.257 | 10.080 | 223,402 | 2.16 | No (3.41x cap) | No (2.52x target) |
| `C2-pbkdf-64_succinct_accel` | [non-standard] | `cpu` (Apple M4 Pro (14c, 48GiB)) | 3,211,264 | 4 | 294.568 | 10.176 | 223,402 | 2.19 | No (3.41x cap) | No (2.54x target) |
| `C1-seed_executor_accel` | Standard | `cpu` (Apple M4 Pro (14c, 48GiB)) | 981,268 | 2 | executor-only | n/a | n/a | n/a | n/a | n/a |
| `C1-seed_executor_sw` | Standard | `cpu` (Apple M4 Pro (14c, 48GiB)) | 13,893,787 | 14 | executor-only | n/a | n/a | n/a | n/a | n/a |
| `C2-pbkdf-512_executor_accel` | [non-standard] | `cpu` (Apple M4 Pro (14c, 48GiB)) | 16,711,961 | 17 | executor-only | n/a | n/a | n/a | n/a | n/a |
| `C2-mnemonic_executor_accel` | Standard | `cpu` (Apple M4 Pro (14c, 48GiB)) | 63,824,004 | 65 | executor-only | n/a | n/a | n/a | n/a | n/a |
| `C2-pbkdf-512_succinct_accel_cuda` | [non-standard] | `cuda` (Intel\(R\)\ Xeon\(R\)\ CPU\ @\ 2.20GHz\ \(12c\,\ 52GiB\)\ +\ NVIDIA\ L4\ \(23034\ MiB\)) | 17,825,792 | 17 | 61.148 | 23.160 | 223,402 | 4.84 | No (3.41x cap) | No (5.79x target) |
| `C1-seed_succinct_accel_cuda` | Standard | `cuda` (Intel\(R\)\ Xeon\(R\)\ CPU\ @\ 2.20GHz\ \(12c\,\ 52GiB\)\ +\ NVIDIA\ L4\ \(23034\ MiB\)) | 1,114,112 | 2 | 5.046 | 23.058 | 223,402 | 5.00 | No (3.41x cap) | No (5.76x target) |
| `C2-mnemonic_succinct_accel_cuda` | Standard | `cuda` (Intel\(R\)\ Xeon\(R\)\ CPU\ @\ 2.20GHz\ \(12c\,\ 52GiB\)\ +\ NVIDIA\ L4\ \(23034\ MiB\)) | 67,633,152 | 65 | 232.635 | 23.200 | 223,402 | 5.09 | No (3.41x cap) | No (5.80x target) |
| `C1-seed_succinct_accel_metal` | Standard | `metal` (Apple M4 Pro (14c, 48GiB) + Apple M4 Pro (20-core Metal)) | 1,114,112 | 2 | 149.270 | 11.143 | 223,402 | 2.39 | No (3.41x cap) | No (2.79x target) |
| Prior Art: bitcoin-dev RISC Zero PoC (Apr 2026) | Standard (BIP-39/32) | Apple M4 Max (Metal/CPU) | n/a | n/a | ~55 | ~1,800 | ~1,700,000 | n/a | No (~25.9x cap) | No (~450x target) |
| **Spec 02 / Spec 03 Target** | **Consensus Cap** | **Consumer Laptop / Node** | **n/a** | **n/a** | **<= 600** | **<= 4.0** | **<= 65,536** | **<= 4.0** | **Required** | **Required** |

## 2. Plonky3 Fixed-Shape AIR Probe (`P3`: `KeccakAir` over `KoalaBear`)

| Variant | Rows | Perms | Hash | FRI Params | Prove (s) | Verify (ms) | Proof (B) | Net Verifier RSS (MiB) | Baseline RSS (MiB) | Conjectured Sec (bits) | Fits 64 KiB Cap? |
| :--- | ---: | ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `keccak_air_2p16_poseidon2_default` | 65,536 | 2730 | `poseidon2` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 2.918 | 29.135 | 1,140,338 | 13.78 | 1.97 | 100 (LDT=100,proven=59) | No (17.40x) |
| `keccak_air_2p16_keccak256_default` | 65,536 | 2730 | `keccak256` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 1.341 | 14.906 | 1,159,437 | 13.44 | 1.97 | 100 (LDT=100,proven=59) | No (17.69x) |
| `keccak_air_2p16_sha256_default` | 65,536 | 2730 | `sha256` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 0.684 | 15.808 | 1,140,530 | 13.58 | 1.97 | 100 (LDT=100,proven=59) | No (17.40x) |
| `keccak_air_2p18_poseidon2_default` | 262,144 | 10922 | `poseidon2` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 7.588 | 18.070 | 1,181,331 | 14.09 | 1.97 | 100 (LDT=100,proven=59) | No (18.03x) |
| `keccak_air_2p18_keccak256_default` | 262,144 | 10922 | `keccak256` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 2.970 | 15.809 | 1,199,125 | 13.50 | 1.97 | 100 (LDT=100,proven=59) | No (18.30x) |
| `keccak_air_2p18_sha256_default` | 262,144 | 10922 | `sha256` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 2.660 | 16.442 | 1,178,611 | 13.20 | 1.97 | 100 (LDT=100,proven=59) | No (17.98x) |
| `keccak_air_2p20_poseidon2_default` | 1,048,576 | 43690 | `poseidon2` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 22.738 | 18.591 | 1,217,026 | 13.77 | 1.97 | 100 (LDT=100,proven=59) | No (18.57x) |
| `keccak_air_2p20_keccak256_default` | 1,048,576 | 43690 | `keccak256` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 12.129 | 14.702 | 1,241,076 | 14.20 | 1.97 | 100 (LDT=100,proven=59) | No (18.94x) |
| `keccak_air_2p20_sha256_default` | 1,048,576 | 43690 | `sha256` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 13.622 | 14.132 | 1,215,906 | 14.11 | 1.97 | 100 (LDT=100,proven=59) | No (18.55x) |
| `keccak_air_2p16_poseidon2_sec100` | 65,536 | 2730 | `poseidon2` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` | 2.308 | 26.157 | 623,538 | 12.80 | 1.97 | 100 (LDT=100,proven=58) | No (9.51x) |
| `keccak_air_2p16_keccak256_sec100` | 65,536 | 2730 | `keccak256` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` | 0.969 | 26.819 | 634,638 | 12.33 | 1.97 | 100 (LDT=100,proven=58) | No (9.68x) |
| `keccak_air_2p16_sha256_sec100` | 65,536 | 2730 | `sha256` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` | 0.867 | 26.847 | 622,706 | 12.58 | 1.97 | 100 (LDT=100,proven=58) | No (9.50x) |
| `keccak_air_2p18_poseidon2_sec100` | 262,144 | 10922 | `poseidon2` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` | 9.129 | 27.319 | 642,771 | 12.89 | 1.97 | 100 (LDT=100,proven=58) | No (9.81x) |
| `keccak_air_2p18_keccak256_sec100` | 262,144 | 10922 | `keccak256` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` | 3.649 | 24.716 | 658,228 | 12.86 | 1.97 | 100 (LDT=100,proven=58) | No (10.04x) |
| `keccak_air_2p18_sha256_sec100` | 262,144 | 10922 | `sha256` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` | 3.078 | 22.826 | 642,387 | 12.80 | 1.97 | 100 (LDT=100,proven=58) | No (9.80x) |

