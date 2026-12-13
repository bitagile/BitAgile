# PRD: ARMv8 Cryptography Extensions (`+sha2`) Hardware Acceleration & Dual-Arch Reproducible Verifier CI

## Goal
Eliminate the ~4.3× software `SHA-256` verification bottleneck for `0xc4` `SLH-DSA-SHA2-128s` on `aarch64` (macOS Apple Silicon and Linux ARM64 nodes) by activating `sha2`'s `asm-aarch64` runtime-detected ARMv8 Cryptography Extensions (`SHA256H`/`SHA256H2`/`SHA256SU0`/`SHA256SU1`) strictly on `target_arch = "aarch64"`, while preserving 100% pure-Rust `x86_64` builds and bit-for-bit `libbitagile_verify.a` reproducibility on both Linux `x86_64` and macOS `aarch64`.

## Acceptance Criteria
1. Scoped `[target.'cfg(target_arch = "aarch64")'.dependencies]` `sha2 = { workspace = true, features = ["asm-aarch64"] }` in `crates/agile-primitives/Cargo.toml` with locked `sha2-asm 0.6.4`.
2. Zero-unsafe `sha256_backend_info()` helper and unit conformance test in `crates/agile-primitives`.
3. `0xc4` `SLH-DSA-SHA2-128s` single-core p95 on `Apple M4 Pro` reduced below `150 µs` (`<= 30 VCU`, strictly within Spec v0.3.0's `60 VCU` budget).
4. Dual-architecture (`ubuntu-24.04` `x86_64-linux` + `macos-15` `aarch64-macos`) bit-for-bit reproducible `libbitagile_verify.a` gate in `.github/workflows/bitagile-ci-and-vcu-bench.yml`.
