# PRD: Sprint 4′A — Runtime Signet Lifecycle Parameters, Canary Trigger & Reproducible Node Packaging

## Goal & User Value

Upgrade the Sprint 3′ Bitcoin Inquisition `29.x` consensus integration (`inquisition/`) from static policy defaults to **runtime height-scheduled and canary-reactive Signet lifecycle resolution**, and package a reproducible `Dockerfile.signet` + multi-arch build script (`linux-x86_64`, `linux-aarch64`, `macos-arm64`) that embeds and verifies the exact `libbitagile_verify.a` SHA-256.

## Allowed Paths

Strictly scoped to `inquisition/**` and `.trellis/tasks/12-13-s4a-signet-runtime-packaging/handoff.md` so `s4a` and `s4b` can execute concurrently with zero merge conflicts:
- `inquisition/include/bitagile_consensus.h`
- `inquisition/patches/0003-bitagile-signet-runtime-params.patch`
- `inquisition/docker/Dockerfile.signet`
- `inquisition/scripts/build_signet_node.sh`
- `inquisition/scripts/verify_asan_ubsan.sh`
- `inquisition/tests/inquisition_consensus_asan_test.cpp`
- `inquisition/README.md`
- `.trellis/tasks/12-13-s4a-signet-runtime-packaging/handoff.md`

## Functional Requirements

1. **Height-Scheduled Lifecycle Configuration (`-bitagilelifecycle`)**:
   - Parse one or more `-bitagilelifecycle=<suite>:<s1_height>:<s2_height>` parameters (`<suite>` in `{classical, lattice, hash}`, `-1` meaning unscheduled).
   - Resolve `BitAgilePolicyConfig` deterministically at every block height `h`:
     - `h < s1_height`: `BITAGILE_STATE_ACTIVE_S0`
     - `s1_height <= h < s2_height`: `BITAGILE_STATE_ISOLATED_S1`
     - `h >= s2_height`: `BITAGILE_STATE_DISABLED_S2`
2. **Leaf Profile & `S1` Surcharge Flags**:
   - `-bitagileleafprofile=default|bip441compat` selecting `(0xc2, 0xc4)` (`BITAGILE_LEAF_PROFILE_DEFAULT`) or `(0xc8, 0xca)` (`BITAGILE_LEAF_PROFILE_BIP441_COMPAT`).
   - `-bitagiles1surcharge=<vcu>` configuring per-input `S1` VCU surcharge (`0..=1000`, default `0`).
3. **On-Chain Canary Fast-Track Trigger (`-bitagilecanary`)**:
   - Support `-bitagilecanary=<suite>:<32B_pk_commit_hex>:<grace_blocks>` (Spec 02 §2.3).
   - When a confirmed block at height `h_trigger` spends an output matching the registered canary `pk_commitment` (proving practical key-recovery break of `<suite>`), schedule `<suite>` to transition unconditionally to `BITAGILE_STATE_DISABLED_S2` at `min(s2_height, h_trigger + grace_blocks)` and unwind cleanly on block disconnect (`DisconnectBlock`).
4. **Inspection RPC (`getbitagileinfo`)**:
   - Expose read-only JSON-RPC `getbitagileinfo` returning `{height, abi_version, leaf_profile, s1_vcu_surcharge, max_block_vcu, suites: {classical, lattice, hash}}` where each suite entry reports `{state, s1_height, s2_height, canary_triggered_height, effective_s2_height}`.
5. **Reproducible Container & Build Script**:
   - Provide `inquisition/docker/Dockerfile.signet` pinned by base image digest, applying `0001`, `0002`, and `0003` cleanly onto Bitcoin Inquisition `29.x` (`3db09a1b5821b049af295091055c39e0f80846c7`), linking `libbitagile_verify.a` from locked `Cargo.lock`, and emitting `SHA256SUMS` covering `libbitagile_verify.a`, `bitcoind`, `bitcoin-cli`, and `bitcoin-util`.

## Acceptance Criteria

1. `git apply --check` succeeds sequentially for `0001`, `0002`, and `0003` against pristine Bitcoin Inquisition `29.x` (`3db09a1`).
2. `bash inquisition/scripts/verify_asan_ubsan.sh` compiles with `-std=c++20 -fsanitize=address,undefined -Wall -Wextra -Werror` and passes all Sprint 3′ suites **plus** height-schedule transitions, canary fast-track activation + reorg disconnect rollback, and `(0xc8, 0xca)` profile switching with **0 ASan/UBSan warnings or leaks**.
3. `inquisition/scripts/build_signet_node.sh --check-only` validates all patch checksums, pinned commit hashes, and reproducible `libbitagile_verify.a` SHA-256 recording.
