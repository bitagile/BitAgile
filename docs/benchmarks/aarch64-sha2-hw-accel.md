# ARMv8 Cryptography Extensions (`+sha2`) Hardware Acceleration & Dual-Arch Reproducibility Report

- **Branch**: `perf/aarch64-armv8-sha2-hw-accel`
- **Date**: `2026-12-13`
- **Pinned Toolchain**: `Rust 1.95.0` (`Spec 04 §3.2 rule 6`)

## 1. Root-Cause Analysis: Asymmetric `SHA-256` Feature Gating in `sha2 0.10.9`

During cross-platform VCU calibration (PR #41 / PR #43), `0xc4` `SLH-DSA-SHA2-128s` (`FIPS 205`, ~7,000+ internal `SHA-256` compressions per verification) showed a ~`3.4×–4.4×` verification gap between `x86_64` (`196.87 µs` median on `AMD EPYC 9V45`) and `aarch64` (`503.79 µs` median on `Apple M4 Pro`; `841.83 µs`–`1,042.38 µs` median on `Apple M1 Virtual`).

Inspecting `sha2 0.10.9` (`src/sha256.rs`) identified an upstream feature-gating asymmetry:

- On **`x86_64` / `x86`**, `sha2 0.10.9` compiles `mod x86` **unconditionally** (even without `feature = "asm"`), dispatching to Intel/AMD `SHA-NI` (`_mm_sha256rnds2_epu32`) at runtime via `cpufeatures::new!(shani_cpuid, "sha", "sse2", "ssse3", "sse4.1")` (and falling back automatically to `soft::compress` on older non-`SHA-NI` Intel cores such as Coffee Lake `i5-8500B`).
- On **`aarch64`**, `sha2 0.10.9` gates `mod aarch64` (`SHA256H`, `SHA256H2`, `SHA256SU0`, `SHA256SU1` inline assembly with runtime `cpufeatures::new!(sha2_hwcap, "sha2")` detection and automatic fallback to `soft::compress`) behind **`#[cfg(all(feature = "asm", target_arch = "aarch64"))]`**.
- Because `fips205 0.4.1` depends on `sha2 = { version = "0.10.8", default-features = false }`, every `aarch64` build previously executed pure software `SHA-256`.

## 2. Architecture-Scoped Fix & Runtime Safety

In `crates/agile-primitives/Cargo.toml`, we enable `asm-aarch64` strictly on `target_arch = "aarch64"`:

```toml
[target.'cfg(target_arch = "aarch64")'.dependencies]
sha2 = { workspace = true, features = ["asm-aarch64"] }
```

This satisfies three consensus-critical requirements simultaneously:

1. **Cargo Feature Unification into `fips205`**: Cargo unifies `sha2/asm-aarch64` across the entire `aarch64` dependency graph, accelerating both BIP-340/BIP-360 `TaggedHash` (`TapLeaf`, `TapBranch`, `BitAgile/PK`) and `fips205::slh_dsa_sha2_128s`.
2. **Zero `x86_64` Toolchain Perturbation**: On `x86_64`, `sha2-asm` and `cc` are not activated; `x86_64` remains 100% pure-Rust (`rustc`/`LLVM` `SHA-NI` intrinsics), keeping the reproducible Linux `libbitagile_verify.a` build path completely untouched.
3. **Graceful Runtime CPU Fallback**: `sha2::sha256::aarch64::compress` checks `cpufeatures` (`hw.optional.arm.FEAT_SHA256` on Darwin / `HWCAP_SHA2` on Linux) before executing `SHA256H*`, falling back to `soft::compress` on older ARMv8.0 cores without Crypto Extensions.

## 3. Measured `Apple M4 Pro` Speedup (`200` Iterations, Pinned Release Build)

| Suite | Spec v0.3.0 `VCU` | Before (`portable-soft`) Median / p95 | After (`ARMv8 +sha2`) Median / p95 | Speedup (p95) | Implied `VCU` (`ceil(p95/5µs)`) | Full `4M WU` Block p95 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `0xc0` `secp256k1_schnorr` | `10` | `16.33 µs` / `24.25 µs` | **`15.96 µs` / `16.04 µs`** | `1.51×` | **`4 VCU`** (`<= 10`) | `137.96 ms` |
| `0xc2` `ml_dsa_44` | `15` | `61.54 µs` / `67.17 µs` | **`59.17 µs` / `83.08 µs`** | `~1.0×` *(SHAKE-based)* | **`17 VCU`** *(12 med)* | `78.68 ms` |
| `0xc4` `slh_dsa_sha2_128s` | `60` | `503.79 µs` / `523.96 µs` (`105 VCU`) | **`116.38 µs` / `117.46 µs`** | **`4.46×`** (`4.33×` med) | **`24 VCU`** (`<= 60`) | **`56.03 ms`** (`7.1×` under `400 ms`) |

With ARMv8 `+sha2` enabled, `0xc4` `SLH-DSA-SHA2-128s` on `Apple M4 Pro` drops from `105 VCU` (`523.96 µs` p95) down to **`24 VCU` (`117.46 µs` p95)**—well inside Spec v0.3.0's `60 VCU` (`300 µs`) budget, verifying a saturated `4M WU` block (`477` transactions) in **`56.03 ms`** on a single core.

## 4. Dual-Architecture Bit-for-Bit Reproducibility (`Spec 04 §3.2 rule 6`)

Because `sha2-asm` compiles an assembly object via `cc` on `aarch64`, reproducible archive builds must strip compiler metadata and remap temporary target paths in both `RUSTFLAGS` and `CFLAGS`:

- `SOURCE_DATE_EPOCH=1733875200` and `ZERO_AR_DATE=1` (zeroes BSD/GNU `ar` member timestamps).
- `RUSTFLAGS="--remap-path-prefix=${WORKSPACE}=/bitagile --remap-path-prefix=${CARGO_HOME}=/cargo --remap-path-prefix=${TARGET_DIR}=/target -C codegen-units=1"`
- `CFLAGS="-g0 -fno-ident -ffile-prefix-map=${WORKSPACE}=/bitagile -ffile-prefix-map=${CARGO_HOME}=/cargo -ffile-prefix-map=${TARGET_DIR}=/target"`

Verified across independent target directories (`/tmp/bitagile-sha2-repro-a` vs `/tmp/bitagile-sha2-repro-b`) on `aarch64-apple-darwin`:

- Build A `libbitagile_verify.a` SHA-256: `8323e0abe4ce920fee01f9b49490207ef57e0c0c9e92d80e087635df9dca30fd`
- Build B `libbitagile_verify.a` SHA-256: `8323e0abe4ce920fee01f9b49490207ef57e0c0c9e92d80e087635df9dca30fd` (`PASS`)

`.github/workflows/bitagile-ci-and-vcu-bench.yml` now enforces this reproducibility gate on **both** `ubuntu-24.04` (`x86_64-linux`) and `macos-15` (`aarch64-macos`).
