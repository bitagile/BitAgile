# Implementation Plan: Sprint 4′ Parent Integration

## Ordered & Parallel Execution Sequence

1. **Wave 1 (Parallelizable — Disjoint Paths)**:
   - Execute `12-13-s4a-signet-runtime-packaging` (`inquisition/**`): runtime `-bitagilelifecycle` / `-bitagileleafprofile` / `-bitagilecanary` / `getbitagileinfo` patch `0003`, C++20 sanitizer tests for height/canary transitions, and reproducible `Dockerfile.signet`.
   - Execute `12-13-s4b-chaos-drill-and-benchmarks` (`crates/agile-p2mr-wallet/**`, `tests/sim_algo_compromise.py`, `results/**`): `bitagile-demo-cli` binary + dual-mode `sim_algo_compromise.py` + Markdown/CSV/JSON benchmark exporter.
2. **Wave 2 (Integration & Public Repro Kit)**:
   - Execute `12-13-s4c-public-signet-and-repro-kit` (`inquisition/deploy/**`, `docker-compose.signet-repro.yml`, `scripts/reproduce_signet_demo.sh`): wire `s4a` container image with `s4b` chaos runner for one-command `--local` and `--public` reproduction, plus public VPS / explorer / faucet deployment configs ready for owner sign-off.
3. **Wave 3 (Published Vectors & Outreach Drafts)**:
   - Execute `12-13-s4d-vectors-and-delving-post` (`tests/vectors/signet_three_break_repro.json`, `docs/outreach/**`): freeze cross-implementation Signet reproduction vectors, Delving Bitcoin walkthrough post draft, and bilingual EN/ZH mining-pool briefings for owner review.

## Validation Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --offline
bash inquisition/scripts/verify_asan_ubsan.sh
python3 tests/sim_algo_compromise.py --mode local-signet --verify-only
bash scripts/reproduce_signet_demo.sh --local
```

## Governance & Safety Gates

- Every child task delivers a 7-section `handoff.md` and DCO-signed commits (`Signed-off-by: isaac.liu <tearsofphoenix@icloud.com>`) on its own feature branch + unmerged PR.
- Every benchmark and vector artifact MUST record the exact `libbitagile_verify.a` SHA-256 and git commit hash (Spec 04 §3.2 rule 6).
- Never provision paid cloud servers or post to external forums/mailing lists autonomously; `s4c` cloud launch and `s4d` external posting are owner-executed gates.
