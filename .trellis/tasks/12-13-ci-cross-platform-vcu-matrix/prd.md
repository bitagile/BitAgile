# PRD: Cross-Platform (`x86_64` Linux & `aarch64` macOS) Consensus Parity & VCU Calibration CI

## Goal & User Value

Implement automated cross-platform verification enforcing **Spec 04 §3.2 rule 4** (platform-independent integer-only verification and identical `VCU` counts across `x86_64` and `aarch64`), **Spec 04 §3.2 rule 6** (reproducible `libbitagile_verify.a` SHA-256 verification), and **Spec 02 §4** (automated single-core `x86_64` vs. `aarch64` `VCU` floor measurement `ceil(p95_ns / 5000)` for `0xc0`, `0xc2`, and stateless `0xc4` `SLH-DSA-SHA2-128s`).

## Allowed Paths

- `.github/workflows/bitagile-ci-and-vcu-bench.yml`
- `scripts/ci_verify_vcu_and_vectors.py`
- `tests/test_ci_verify_vcu_and_vectors.py`
- `.trellis/tasks/12-13-ci-cross-platform-vcu-matrix/**`

## Acceptance Criteria

1. `python3 -m unittest tests/test_ci_verify_vcu_and_vectors.py -v` exits `0`, verifying live `capture` (`14` deterministic consensus cases across `default` and `bip441compat`), cross-platform `compare` `VCU` floor computation, and immediate consensus-divergence failure on any mismatched `total_vcu` or `wtxid`.
2. `.github/workflows/bitagile-ci-and-vcu-bench.yml` defines a least-privilege (`contents: read`) matrix across `ubuntu-24.04` (`x86_64-linux`) and `macos-15` (`aarch64-macos`) running `cargo fmt`, `clippy -D warnings`, `cargo test`, C++20 ASan+UBSan, `ci_verify_vcu_and_vectors.py capture` + `compare`, and a bit-for-bit reproducible Linux `libbitagile_verify.a` check.
