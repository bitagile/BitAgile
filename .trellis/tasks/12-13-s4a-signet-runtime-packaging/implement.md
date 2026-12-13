# Implementation Plan: Sprint 4′A (`12-13-s4a-signet-runtime-packaging`)

1. **Prerequisite Check**: Confirm branch is stacked on `feat/r3-inquisition-deployment` (`5926165`) and `bash inquisition/scripts/verify_asan_ubsan.sh` passes.
2. **Extend `inquisition/include/bitagile_consensus.h`**:
   - Implement `SuiteSchedule`, `LifecycleScheduleTable`, CLI flag parsers (`ParseLifecycleArg`, `ParseCanaryArg`, `ParseLeafProfileArg`), height-based `ResolvePolicyAtHeight(height)`, canary detection, and reorg rollback `OnDisconnectBlock(height)`.
3. **Generate & Verify `inquisition/patches/0003-bitagile-signet-runtime-params.patch`**:
   - Wire `-bitagilelifecycle`, `-bitagileleafprofile`, `-bitagiles1surcharge`, `-bitagilecanary`, and `getbitagileinfo` into Bitcoin Inquisition `29.x` on top of `0001 + 0002`.
   - Verify `git apply --check` for `0001 -> 0002 -> 0003`.
4. **Add Reproducible Container & Build Tooling**:
   - Write `inquisition/docker/Dockerfile.signet` and `inquisition/scripts/build_signet_node.sh`.
5. **Sanitizer Tests (`Suite 6`)**:
   - Extend `inquisition/tests/inquisition_consensus_asan_test.cpp` with `Suite 6` testing height-driven `S0 -> S1 -> S2`, canary fast-track trigger + `grace_blocks` countdown, and `OnDisconnectBlock` reorg recovery under ASan + UBSan.
6. **Handoff**: Write 7-section `.trellis/tasks/12-13-s4a-signet-runtime-packaging/handoff.md`.
