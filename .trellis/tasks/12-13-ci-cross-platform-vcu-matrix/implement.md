# Implementation Plan: Cross-Platform CI & VCU Matrix (`12-13-ci-cross-platform-vcu-matrix`)

1. Implement `scripts/ci_verify_vcu_and_vectors.py` (`capture` and `compare` subcommands) in pure Python 3 stdlib.
2. Add `tests/test_ci_verify_vcu_and_vectors.py` testing live `capture`, cross-platform `compare`, and divergence rejection.
3. Author `.github/workflows/bitagile-ci-and-vcu-bench.yml` (`consensus-and-vcu-matrix`, `cross-platform-vcu-parity-gate`, `reproducible-linux-verifier-check`).
4. Execute local unit tests and live `capture` run; write 7-section `handoff.md`.
