# Handoff: Track R3 — Bitcoin Inquisition Research and Concrete Port Plan (`research/inquisition/`)

## 1. Summary

Completed the Sprint 3′ research investigation (`12-09-r3-inquisition-research`) for BitAgile component C4 (`docs/roadmap.md` §2) with zero product code modified. Inspected live shallow clones of `bitcoin-inquisition/bitcoin` (`29.x` at `3db09a1b5821b049af295091055c39e0f80846c7`), `bitcoin-inquisition/binana`, `bitcoin/bips` (`c1adae92e056679a24d0849d46a9909e5f3cbf93`), `jeanpablojp/bitcoin-p2mr` (`ff0c0c3b35504be95ad0fc94d89a76d5076aeaec`), and `jeanpablojp/bitcoin` (`p2mr-regtest` at `31bea03dbcc22ae56936fa4bd76de64649036e58`). Answered all six PRD research questions (`Q1–Q6`) with primary-source URLs, commit hashes, and C++ file/line references in `research/inquisition/report.md`, and produced an 11-step implementation plan (`Steps A1–A5` for upstreamable BIP-360 v0.13.0 and `Steps B1–B6` for BitAgile Rust FFI, `0xc2`/`0xc4` leaves, `S0/S1/S2` lifecycle, `S1` drain-only rule, and `80,000 VCU` block accounting) in `research/inquisition/port-plan.md`.

## 2. Deliverables & Paths

- `research/inquisition/.gitignore` — Ignores local shallow clones under `research/inquisition/.ext/`.
- `research/inquisition/report.md` — Comprehensive primary-source answers to Q1 (Inquisition `29.x` / `v29.4-inq` status & `binana.py` / `HereticalDeployment` architecture), Q2 (maintainer workflow & PRs #99, #100, #102), Q3 (BIP-360 v0.13.0 depth-0 revert, official test vectors, `jeanpablojp/bitcoin@31bea03d` MIT fork diff breakdown, and confirmation of 0 open BIP-360 PRs/issues on Inquisition), Q4 (Part `(a)` porting effort estimate at High 85–90% confidence), Q5 (Part `(b)` C++ hooks, CMake static Rust FFI linkage modeled on PR #115 `BitcoinSimplicity`, and Tapleaf `0xc2` collision analysis against open PR #119 BIP-441), and Q6 (upstream merge risk assessment & ~$50–$105/mo public BitAgile Signet fallback budget).
- `research/inquisition/port-plan.md` — Ordered step plan (`A1–A5` + `B1–B6`) detailing goal, exact files touched, LOC/day effort estimate, dependencies, and executable acceptance tests per step, ready for `12-09-r3-inquisition-deployment`.
- `.trellis/tasks/12-09-r3-inquisition-research/handoff.md` — This 7-section handoff document.

## 3. Verification Commands & Outputs

Executed from `/Users/isaac/workspace/AI/BitAgile` on branch `research/r3-inquisition-plan`:

1. `test -f research/inquisition/report.md && test -f research/inquisition/port-plan.md && echo ok`
   - Output: `ok`
   - Exit code: `0`
2. `git status --short` (verified on staged tree prior to commit)
   - Staged paths (`git diff --cached --name-only`): `research/inquisition/.gitignore`, `research/inquisition/report.md`, `research/inquisition/port-plan.md`, `.trellis/tasks/12-09-r3-inquisition-research/handoff.md` (strictly allowed paths only; zero product code, zero `.ext/` clones tracked).
   - Exit code: `0`

## 4. Key Findings & Architectural Decisions

1. **Upstream BIP-360 v0.13.0 & `jeanpablojp/bitcoin@31bea03d` Alignment**: Both upstream `bitcoin/bips` (`PR #2388`, `2026-12-09`) and JP's MIT-licensed Core fork (`31bea03d`, `2026-12-09`) already switched to BIP-360 v0.13.0 (normal script execution at depth `m = 0`) and include `39` construction/PQC/spending test vectors. Nobody has opened a BIP-360 PR or issue on `bitcoin-inquisition/bitcoin` or `bitcoin-inquisition/binana`, making Part `(a)` (`~235` prod LOC) an unclaimed, high-value upstream contribution.
2. **Critical Tapleaf `0xc2` Collision (`PR #119`)**: Open Inquisition `PR #119` (`BIN-2026-0441-000`, BIP-440 & BIP-441 Script Restoration) claims Tapleaf version `0xc2`, colliding with BitAgile Spec 01 v0.3.0's `LEAF_VERSION_LATTICE = 0xc2`. Step B3 isolates leaf numbers in `src/script/bitagile.h` so standalone BitAgile Signet runs `(0xc2, 0xc4)` while co-deployment alongside BIP-441 switches cleanly to `(0xc8, 0xca)` (recommended for a future Spec 01 v0.3.1 update).
3. **Lock-Free Parallel `S1` Drain & `80,000 VCU` Enforcement**: By precomputing `IsDrainCompliant(tx)` once before queueing `CScriptCheck` tasks in `ConnectBlock` (`src/validation.cpp:2677`) and passing atomic per-tx drain flags and an atomic per-block `nBlockVcu` accumulator into `CScriptCheck`, Inquisition keeps full multi-threaded script verification while enforcing both transaction-level `S1` output restrictions and the `80,000 VCU` block cap.
4. **Decoupled Upstream `(a)` + Dedicated BitAgile Signet `(a)+(b)`**: Part `(a)` stays pure C++20 for upstream Inquisition review, while Part `(b)` links `libbitagile_verify.a` into `bitcoin_consensus` and `bitcoinkernel` (mirroring PR #115 `BitcoinSimplicity`) and deploys to a custom `-signetchallenge` BitAgile Signet (~$50–$105/month total infra cost).

## 5. Deviations / Open Questions

- **None from PRD scope**: All 6 research questions and all step-plan fields are complete with primary-source citations.
- **Open item flagged for Sprint 3′ / Spec 01**: Assign the measured reference-machine `VCU` value for `SLH-DSA-SHA2-128s` (`0xc4`, `alg_tag = 0x12`, currently `[UNMEASURED]` in Spec 02 §4) in Step B1 before freezing BitAgile Signet parameters, and decide whether to proactively renumber `0xc2/0xc4 -> 0xc8/0xca` in Spec 01 v0.3.1 to avoid colliding with BIP-441.

## 6. Review Notes

- Branch: `research/r3-inquisition-plan` (based on `main` `7d97597`).
- External shallow clones used during inspection were kept outside tracked Git tree and cleaned up; zero product crates or specs were altered.

## 7. Next Steps

- Review PR `research/r3-inquisition-plan` -> `main` (unmerged).
- Use `research/inquisition/port-plan.md` (`Steps A1–A5` and `Steps B1–B6`) directly as the execution checklist for `.trellis/tasks/12-09-r3-inquisition-deployment`.
