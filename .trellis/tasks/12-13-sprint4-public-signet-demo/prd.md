# PRD: Sprint 4′ — Public BitAgile Signet Three-Break Chaos Rehearsal, Benchmarks & Reproducible Kit

## Goal & User Value

Deliver **Sprint 4′** (`docs/roadmap.md` §3, Credibility Plan Milestone **M4 — Public demo**), turning the Sprint 1 wallet SDK (`C1`), Suite Lifecycle state machine (`C2`), and Sprint 3′ Bitcoin Inquisition `29.x` deployment (`C4`) into a **third-party-reproducible public Signet demonstration and benchmark suite**.

Specifically, prove end-to-end on a real multi-node Bitcoin Inquisition `29.x` Signet network that a single BIP-39 mnemonic funding a single Witness v2 `Pay-to-Merkle-Root (P2MR)` (`tb1z...`) receive address survives **three consecutive cryptographic failure transitions** (`0xc0` `S0 -> S1` drain-only isolation -> `0xc0` `S2` disablement -> emergency canary fast-track `S2` disablement of `0xc2` `ML-DSA-44` with seamless failover to `0xc4` `SLH-DSA-SHA2-128s`), moving 100% of funds safely with **zero change to the original receive address**, while exporting reproducible `WU` / `VCU` / TPS benchmark curves and one-command external verification artifacts.

## Background & Confirmed Repository Facts

- **Completed upstream deliverables**:
  - Sprint 1 (`s1a`–`s1d`, PRs #25–#28): `crates/agile-primitives` and `crates/agile-p2mr-wallet` implementing `0xc0` Schnorr (`10 VCU`), `0xc2` `ML-DSA-44` (`15 VCU`), `0xc4` `SLH-DSA-SHA2-128s` (`60 VCU`), atomic `fsync+rename` WAL counter anti-rollback fallback, `FailoverSelector`, and `39/39` official BIP-360 v0.13.0 vector conformance.
  - Track L (PR #29): standalone BIP draft `docs/bips/bip-suite-lifecycle.mediawiki` specifying `S0/S1/S2`, Witness v2+ Drain-Only Output Rule, dual-speed scheduled + canary fast-track transitions, and `80,000 VCU` block cap.
  - Track R3 & Sprint 3′ (PRs #30, #33): `crates/bitagile-ffi` (`libbitagile_verify.a`), `inquisition/patches/0001-bip360-p2mr-v0.13-heretical.patch`, and `inquisition/patches/0002-bitagile-ffi-lifecycle-vcu.patch` verified clean under C++20 AddressSanitizer + UndefinedBehaviorSanitizer.
- **Per ADR 0001**: `0xc6` (`OP_STARK_VERIFY`) is excluded from v1 scope. Exposed bare-key legacy outputs not migrated before `S2` remain frozen under the explicit I4 exception (Spec 00 I4; Spec 02 §3.4) and must be demonstrated transparently in the rehearsal alongside unexposed `P2MR` survival.

## Architectural Defaults

1. **Dual-Mode Rehearsal Runner (`--mode local-signet` & `--mode public-signet`)**:
   - `tests/sim_algo_compromise.py` defaults to `--mode local-signet` (spawning a deterministic 2-node patched `bitcoind -signet` network with a local test `-signetchallenge` key, executing all 4 epochs offline in CI/laptop environments at zero cloud cost) and switches seamlessly to `--mode public-signet --rpc-url ...` to verify or replay against the live public BitAgile Signet (`s4c`).
2. **Leaf Version Profile Coverage**:
   - Default public BitAgile Signet uses Spec 01 v0.3.0 `(0xc2, 0xc4)` (`-bitagileleafprofile=default`), while `tests/sim_algo_compromise.py` also runs an automated regression pass under `-bitagileleafprofile=bip441compat` `(0xc8, 0xca)` so co-deployment with Bitcoin Inquisition PR #119 (BIP-440/441 Tapleaf `0xc2`) stays continuously verified.
3. **Owner Gate on External Infrastructure & Public Posting**:
   - All code, Dockerfiles, deployment manifests, vector bundles, and outreach drafts are prepared and verified in-repo; provisioning paid VPS instances (`~$50–$105/month`) and publishing posts externally require explicit project-owner execution/approval.

## Child-Task Map & Explicit Execution Ordering

1. **`12-13-s4a-signet-runtime-packaging`** *(Requires Sprint 3′ `12-09-r3-inquisition-deployment`)*:
   - Add runtime height-scheduled & canary-triggered lifecycle flags (`-bitagilelifecycle=<suite>:<s1_height>:<s2_height>`, `-bitagileleafprofile=default|bip441compat`, `-bitagiles1surcharge=<vcu>`, and `getbitagileinfo` RPC) in `inquisition/patches/0003-bitagile-signet-runtime-params.patch`, plus reproducible `inquisition/docker/Dockerfile.signet` and multi-arch build script recording `libbitagile_verify.a` SHA-256.
2. **`12-13-s4b-chaos-drill-and-benchmarks`** *(Can run in parallel with `s4a` using disjoint paths; integrates against `s4a` binary for end-to-end run)*:
   - Add deterministic CLI `bitagile-demo-cli` inside `crates/agile-p2mr-wallet` (`src/bin/bitagile-demo-cli.rs`) and implement `tests/sim_algo_compromise.py` executing the 4-epoch three-break chaos drill + `(0xc8, 0xca)` regression + `80,000 VCU` block-cap saturation test, exporting `results/sprint4_chaos_benchmark.{md,csv,json}`.
3. **`12-13-s4c-public-signet-and-repro-kit`** *(Requires `s4a` and `s4b`)*:
   - Deliver public BitAgile Signet infrastructure-as-code (`inquisition/deploy/` covering custom `-signetchallenge` generator, 1 block-signer + 2 P2P/RPC seed node configs, rate-limited multi-epoch faucet, and `tb1z...`-aware explorer config) plus third-party one-command verifier `scripts/reproduce_signet_demo.sh` & `docker-compose.signet-repro.yml`.
4. **`12-13-s4d-vectors-and-delving-post`** *(Requires `s4b` and `s4c`)*:
   - Package recorded Signet transactions, block heights, witness stacks, and artifact hashes into `tests/vectors/signet_three_break_repro.json`, draft the reproducible Delving Bitcoin walkthrough `docs/outreach/delving-signet-demo-post.md`, and author bilingual (EN/ZH) informational mining-pool briefings `docs/outreach/mining-pool-briefing.{en,zh}.md` (`docs/influence-plan.md` §4).

## Cross-Child Acceptance Criteria

1. **Zero-Address-Change Three-Break Survival (`100%` Fund Recovery)**:
   - Across Epoch 1 (`All S0` -> `0xc0` `10 VCU`), Epoch 2 (`0xc0 = S1` -> legacy `P2WPKH`/`P2TR` outputs rejected with `InvalidS1DrainOutput`, `P2MR` drain mined), Epoch 3 (`0xc0 = S2` -> `0xc0` rejected with `SuiteDisabled`, existing `tb1z...` UTXO spent via `0xc2` `ML-DSA-44` `15 VCU`), and Epoch 4 (`0xc2 = S2` via canary fast-track -> `0xc2` rejected, existing `tb1z...` UTXO spent via `0xc4` `SLH-DSA-SHA2-128s` `60 VCU`), 100% of funds on the original `tb1z...` address remain spendable without rotating the receive address.
2. **2D DoS Accounting (`WU` + `80,000 VCU`) & Artifact Provenance**:
   - Benchmark outputs (`results/sprint4_chaos_benchmark.{md,csv,json}`) report exact witness byte sizes, virtual bytes (`vB`), theoretical max transactions per 4 MWU / `80,000 VCU` block, wall-clock verification latency per input, and the exact `libbitagile_verify.a` SHA-256 and git commit hash (Spec 04 §3.2 rule 6).
3. **One-Command Third-Party Reproducibility**:
   - Running `bash scripts/reproduce_signet_demo.sh --local` from a clean checkout builds/pulls the pinned Signet node image, replays all 4 epochs end-to-end, verifies every consensus rejection and mined block hash, and exits `0` with zero manual configuration.
4. **Credibility & Communication Hygiene**:
   - All public-facing documents (`docs/outreach/*`) uphold `docs/credibility-plan.md` §2 and `docs/influence-plan.md` §7 (no hype, explicit tags on any unmeasured estimates, transparent statement of the exposed-key `S2` freeze exception, complementary framing alongside BIP-360/361, and zero automated external posting).
