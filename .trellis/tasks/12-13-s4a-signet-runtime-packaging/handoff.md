# Handoff: Sprint 4′A — Runtime Signet Lifecycle Parameters, Canary Fast-Track & Reproducible Node Packaging

## 1. Summary

Completed `12-13-s4a-signet-runtime-packaging` (Wave 1 of `12-13-sprint4-public-signet-demo`), upgrading the Sprint 3′ Bitcoin Inquisition `29.x` deployment (`inquisition/`) with height-indexed `S0/S1/S2` lifecycle schedules, on-chain canary fast-track `S2` activation + reorg rollback, `getbitagileinfo` RPC telemetry, and reproducible multi-stage container packaging (`Dockerfile.signet`):

1. **Runtime Height & Canary Schedule Engine (`inquisition/include/bitagile_consensus.h`)**:
   - Implemented `bitagile::SuiteSchedule` and `bitagile::LifecycleScheduleTable` parsing `-bitagilelifecycle=<suite>:<s1_height>:<s2_height>`, `-bitagileleafprofile=default|bip441compat`, `-bitagiles1surcharge=<0..1000>`, and `-bitagilecanary=<suite>:<64_hex_pk_commit>:<grace_blocks>`.
   - Deterministically resolves `BitAgilePolicyConfig` at every block height `h`, observes confirmed Witness v2 `P2MR` spends to latch on-chain canary breaks (`effective_s2 = min(s2_height, h_trigger + grace_blocks)`), unwinds canary triggers cleanly on `OnDisconnectBlock(height)`, and formats `getbitagileinfo` JSON responses.
2. **Stacked Inquisition `29.x` Patch (`inquisition/patches/0003-bitagile-signet-runtime-params.patch`)**:
   - Layers height-based `ResolvePolicyAtHeight(pindex->nHeight)`, canary observation in `ConnectBlock`, reorg unwind in `DisconnectBlock`, and `getbitagileinfo` in `RegisterBlockchainRPCCommands` (`src/rpc/blockchain.cpp`) cleanly atop `0001` and `0002` against Bitcoin Inquisition `29.x` (`3db09a1b5821b049af295091055c39e0f80846c7`).
3. **Reproducible Multi-Stage Packaging (`inquisition/docker/Dockerfile.signet` & `inquisition/scripts/build_signet_node.sh`)**:
   - Builds `libbitagile_verify.a` from locked `Cargo.lock`, applies `0001 -> 0002 -> 0003` onto pinned Inquisition commit `3db09a1`, compiles `bitcoind`, `bitcoin-cli`, `bitcoin-tx`, `bitcoin-util`, and `signet-miner`, and emits `/opt/bitagile/SHA256SUMS` + JSON provenance manifest.

## 2. Deliverables & Paths

Strictly scoped to `inquisition/**` and `.trellis/tasks/12-13-s4a-signet-runtime-packaging/**` (zero overlap with `s4b`):

- `inquisition/include/bitagile_consensus.h` — added `SuiteKind`, `SuiteSchedule`, and `LifecycleScheduleTable` (`ParseLifecycleArg`, `ParseCanaryArg`, `ParseLeafProfileArg`, `ParseS1SurchargeArg`, `ResolvePolicyAtHeight`, `ConnectSignetBlockAtHeight`, `OnDisconnectBlock`, `FormatGetBitAgileInfoJson`).
- `inquisition/patches/0003-bitagile-signet-runtime-params.patch` — DCO-signed unified patch stacked on `0001` + `0002` against Bitcoin Inquisition `29.x` (`3db09a1`).
- `inquisition/docker/Dockerfile.signet` — multi-stage reproducible container image (`rust-verifier -> inquisition-builder -> signet-runtime`) emitting `/opt/bitagile/SHA256SUMS`.
- `inquisition/scripts/build_signet_node.sh` — automated `--check-only` / `--docker` build & patch-chain SHA-256 manifest verifier.
- `inquisition/scripts/verify_asan_ubsan.sh` — updated Step `[3/4]` to verify `0001 -> 0002 -> 0003` sequential patch application alongside Suites 1–6.
- `inquisition/tests/inquisition_consensus_asan_test.cpp` — added `Suite 6` (`RunSuite6RuntimeLifecycleAndCanaryReorg`) under C++20 AddressSanitizer + UndefinedBehaviorSanitizer.
- `inquisition/README.md` — documented `0003` patch, runtime CLI flags, `getbitagileinfo`, and container build workflow.
- `.trellis/tasks/12-13-s4a-signet-runtime-packaging/{task.json, prd.md, design.md, implement.md, implement.jsonl, check.jsonl, handoff.md}`.

## 3. Verification Commands, Artifact Hashes & Outputs

- `bash inquisition/scripts/verify_asan_ubsan.sh`: **exit code 0** (`clang++ -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror` — **0 compiler warnings, 0 linker warnings, 0 ASan/UBSan findings**):
  - `[3/4]` Clean sequential `git apply --check` & `git apply` of `0001`, `0002`, and `0003` onto Bitcoin Inquisition `29.x` (`3db09a1`) + `src/binana.py` codegen: **PASS**
  - `[Suites 1–5]` ABI v1, `catch_unwind == -1`, `39/39` official BIP-360 v0.13.0 vectors, Sprint 1 golden vectors, Signet `InvalidS1DrainOutput`, 4-epoch failover, `(0xc8, 0xca)` mode, and `80,000 VCU` cap: **PASS**
  - `[Suite 6]` Malformed CLI flag rejection, height-scheduled `S0 -> S1 -> S2` transitions (`h = 100, 150, 200` with `5 VCU` `S1` surcharge), lattice `0xc2` canary break at `h = 210` + `10`-block grace window tripping `0xc2 -> S2` at `h = 220` ahead of scheduled `h = 500`, `OnDisconnectBlock(210)` reorg rollback restoring `0xc2 -> S0`, `getbitagileinfo` JSON verification, and `bip441compat` profile toggle: **PASS**
- `bash inquisition/scripts/build_signet_node.sh --check-only`: **exit code 0**:
  - `inquisition_base_commit`: `3db09a1b5821b049af295091055c39e0f80846c7`
  - `libbitagile_verify_sha256` (default release build): `e133a644a79ea84c2e77d49c2d6298b39bbf1899acfb9fe2fb362c393914b6c6`
  - `0003_signet_runtime_params_sha256`: `52fb0728e1456691a3d7d12c9a151aace9bac3c928354777c5f582c3ce9571e0`

## 4. Key Design Decisions

- **Header-Only Consensus Schedule Table Shared Between Daemon Patch & Sanitizer Harness**: Keeping `LifecycleScheduleTable` integer-only and header-only inside `bitagile_consensus.h` guarantees the exact C++20 state machine patched into `src/validation.cpp` and `src/rpc/blockchain.cpp` is exercised line-for-line under ASan and UBSan in `Suite 6`.
- **Reorg-Safe Canary Triggering**: Recording `canary_triggered_height` at block connection time (after all transaction scripts and VCU limits succeed) and resetting `canary_triggered_height = -1` whenever `canary_triggered_height >= disconnected_height` ensures chain reorganizations cannot leave orphaned canary states latched.

## 5. Acceptance Criteria Checklist (`prd.md`)

- [x] `git apply --check` succeeds sequentially for `0001 -> 0002 -> 0003` against pristine Bitcoin Inquisition `29.x` (`3db09a1`).
- [x] `bash inquisition/scripts/verify_asan_ubsan.sh` passes Suites 1–6 under `-fsanitize=address,undefined -Wall -Wextra -Werror` with 0 warnings and 0 leaks.
- [x] `inquisition/scripts/build_signet_node.sh --check-only` validates all patch checksums, pinned commit hashes, and `libbitagile_verify.a` SHA-256 recording.

## 6. Review Notes

- Branch: `feat/s4a-signet-runtime-packaging` (stacked on `feat/r3-inquisition-deployment` `5926165` / PR #33).
- File paths are strictly disjoint from `feat/s4b-chaos-drill-and-benchmarks`.

## 7. Next Steps

- Combine `s4a` (`Dockerfile.signet` + `0003` patch) and `s4b` (`bitagile-demo-cli` + `tests/sim_algo_compromise.py`) in Wave 2 child task `12-13-s4c-public-signet-and-repro-kit` (`docker-compose.signet-repro.yml`, stdlib `tb1z...` faucet, and `scripts/reproduce_signet_demo.sh`).
