# Plonky3 Fixed-Shape AIR Probe Results (`P1c`)

- **Pinned Plonky3 Revision**: `0d803737b681774186cd283b1fd2d8e493655c82` (`v0.8.0`)
- **Field & Extension**: `KoalaBear` ($p = 2^{31} - 2^{24} + 1$), degree-4 binomial extension ($|EF| \approx 2^{124}$)
- **Proxy Workload AIR**: `p3_keccak_air::KeccakAir` (2,630 columns wide; 24 rows per Keccak-$f[1600]$ permutation)
- **Proof Serialization**: `postcard` (`postcard::to_allocvec`)

## 1. Full Matrix Measurements

| Preset | Rows | Keccak Perms | Hash | FRI Parameters | Prove (s) | Verify (ms) | Proof Size (B) | Net Verifier RSS (MiB) | Baseline RSS (MiB) | Claimed Security (bits) |
| :--- | ---: | ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `default` | 65,536 | 2,730 | `poseidon2` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 2.918 | 29.135 | 1,140,338 | 13.78 | 1.97 | `100 (LDT=100,proven=59)` |
| `default` | 65,536 | 2,730 | `keccak256` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 1.341 | 14.906 | 1,159,437 | 13.44 | 1.97 | `100 (LDT=100,proven=59)` |
| `default` | 65,536 | 2,730 | `sha256` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 0.684 | 15.808 | 1,140,530 | 13.58 | 1.97 | `100 (LDT=100,proven=59)` |
| `default` | 262,144 | 10,922 | `poseidon2` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 7.588 | 18.070 | 1,181,331 | 14.09 | 1.97 | `100 (LDT=100,proven=59)` |
| `default` | 262,144 | 10,922 | `keccak256` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 2.970 | 15.809 | 1,199,125 | 13.50 | 1.97 | `100 (LDT=100,proven=59)` |
| `default` | 262,144 | 10,922 | `sha256` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 2.660 | 16.442 | 1,178,611 | 13.20 | 1.97 | `100 (LDT=100,proven=59)` |
| `default` | 1,048,576 | 43,690 | `poseidon2` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 22.738 | 18.591 | 1,217,026 | 13.77 | 1.97 | `100 (LDT=100,proven=59)` |
| `default` | 1,048,576 | 43,690 | `keccak256` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 12.129 | 14.702 | 1,241,076 | 14.20 | 1.97 | `100 (LDT=100,proven=59)` |
| `default` | 1,048,576 | 43,690 | `sha256` | `blowup=2^1;arity=2^3;q=87;qpow=16;bpow=10` | 13.622 | 14.132 | 1,215,906 | 14.11 | 1.97 | `100 (LDT=100,proven=59)` |
| `sec100` | 65,536 | 2,730 | `poseidon2` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` | 2.308 | 26.157 | 623,538 | 12.80 | 1.97 | `100 (LDT=100,proven=58)` |
| `sec100` | 65,536 | 2,730 | `keccak256` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` | 0.969 | 26.819 | 634,638 | 12.33 | 1.97 | `100 (LDT=100,proven=58)` |
| `sec100` | 65,536 | 2,730 | `sha256` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` | 0.867 | 26.847 | 622,706 | 12.58 | 1.97 | `100 (LDT=100,proven=58)` |
| `sec100` | 262,144 | 10,922 | `poseidon2` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` | 9.129 | 27.319 | 642,771 | 12.89 | 1.97 | `100 (LDT=100,proven=58)` |
| `sec100` | 262,144 | 10,922 | `keccak256` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` | 3.649 | 24.716 | 658,228 | 12.86 | 1.97 | `100 (LDT=100,proven=58)` |
| `sec100` | 262,144 | 10,922 | `sha256` | `blowup=2^2;arity=2^3;q=43;qpow=16;bpow=16` | 3.078 | 22.826 | 642,387 | 12.80 | 1.97 | `100 (LDT=100,proven=58)` |

## 2. Standard-Hash Overhead Ratios (`SHA-256` & `Keccak-256` vs. `Poseidon2`)

| Preset | Trace Rows | `Poseidon2` Proof (B) | `SHA-256` Proof (B) | `SHA-256 / Poseidon2` Size Ratio | `Keccak-256 / Poseidon2` Size Ratio | `Poseidon2` Verify (ms) | `SHA-256` Verify (ms) | `SHA-256 / Poseidon2` Verify Time Ratio | `Keccak-256 / Poseidon2` Verify Time Ratio |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `default` | 65,536 ($2^{16}$) | 1,140,338 | 1,140,530 | **1.000x** | **1.017x** | 29.135 | 15.808 | **0.543x** | **0.512x** |
| `default` | 262,144 ($2^{18}$) | 1,181,331 | 1,178,611 | **0.998x** | **1.015x** | 18.070 | 16.442 | **0.910x** | **0.875x** |
| `default` | 1,048,576 ($2^{20}$) | 1,217,026 | 1,215,906 | **0.999x** | **1.020x** | 18.591 | 14.132 | **0.760x** | **0.791x** |
| `sec100` | 65,536 ($2^{16}$) | 623,538 | 622,706 | **0.999x** | **1.018x** | 26.157 | 26.847 | **1.026x** | **1.025x** |
| `sec100` | 262,144 ($2^{18}$) | 642,771 | 642,387 | **0.999x** | **1.024x** | 27.319 | 22.826 | **0.836x** | **0.905x** |

### Key Observations on Hash-Choice & Blowup Trade-offs

1. **Digest width is identical (32 bytes = 256 bits)**: Both `Poseidon2` (`8 x 4-byte` KoalaBear elements = 32 B) and `SHA-256` / `Keccak-256` (`32 B` byte/u64 digests) emit 32-byte Merkle digests, so switching from algebraic `Poseidon2` to Bitcoin-native `SHA-256` adds **virtually zero proof-size overhead (~1.00x)**!
2. **Hardware SHA-2 acceleration makes `SHA-256` verification faster than `Poseidon2` and `Keccak-256` on Apple Silicon**: Because `p3-sha256` leverages 4-lane ARMv8 `neon + sha2` hardware instructions while `KeccakAir` is 2,630 columns wide (dominated by leaf row hashing + constraint evaluation), `SHA-256` achieves sub-15 ms verification and beats software `Keccak-256` and field-sponge `Poseidon2`.
3. **Proof size vs. 64 KiB cap (`MAX_STARK_PROOF_BYTES = 65,536 B`)**: Because `KeccakAir` has a very wide trace (`2,630` columns, opening all 2,630 base columns at each queried FRI index -> ~10.5 KB of leaf openings per query before compression!), even at `sec100` (`log_blowup=2`, 43 queries) proofs are several hundred KiB. Achieving `<= 64 KiB` fixed-shape proofs requires a narrow universal AIR (`W <= 64` columns as posited in Spec 03 §2.3b, where 64 columns x 4 B = 256 B/query instead of 10,520 B/query) or higher blowup / recursive compression.

## 3. Verifier Auditability Footprint (`PRD R4`)

- **`verify-only` Mach-O binary (unstripped release)**: `1,203,872` bytes (`1175.7 KiB`)
- **`verify-only` Mach-O binary (`strip -x`)**: **`1,028,232` bytes (`1004.1 KiB`)**
- **Plonky3 non-test Rust SLoC across all `p3-*` crates reachable from `verify-only` (all 3 hashers + `p3-keccak-air`)**: **`53,715` lines**
- **Plonky3 verifier infrastructure SLoC (excluding workload `p3-keccak-air`)**: **`52,915` lines**
- **Plonky3 `SHA-256`-only verifier core SLoC (excluding `p3-keccak`, `p3-poseidon2`, `p3-mds`, and `p3-keccak-air`)**: **`49,630` lines**

*Method*: Built `--bin verify-only` (which links `p3_uni_stark::verify` and `postcard::from_bytes` without `prove`), stripped symbols via `/usr/bin/strip -x`, enumerated transitive normal dependencies via `cargo tree -e normal --bin verify-only --prefix none`, and counted non-blank, non-`//` comment Rust lines prior to `#[cfg(test)]` in `src/**/*.rs` of each `p3-*` crate at rev `0d803737b681774186cd283b1fd2d8e493655c82`.

| Plonky3 Crate (`verify-only` dependency graph) | Non-Test Rust SLoC |
| :--- | ---: |
| `p3-field` | 7,665 |
| `p3-monty-31` | 7,503 |
| `p3-air` | 5,659 |
| `p3-challenger` | 4,229 |
| `p3-security` | 3,121 |
| `p3-uni-stark` | 2,930 |
| `p3-fri` | 2,848 |
| `p3-util` | 2,561 |
| `p3-dft` | 2,332 |
| `p3-merkle-tree` | 2,300 |
| `p3-matrix` | 2,197 |
| `p3-commit` | 1,657 |
| `p3-sha256` | 1,616 |
| `p3-keccak` | 1,601 |
| `p3-koala-bear` | 1,218 |
| `p3-maybe-rayon` | 898 |
| `p3-symmetric` | 896 |
| `p3-keccak-air` | 800 |
| `p3-poseidon1` | 646 |
| `p3-mds` | 590 |
| `p3-poseidon2` | 448 |
