# Technical Design: Sprint 4′A — Runtime Lifecycle Resolver & `Dockerfile.signet`

## `SuiteLifecycleSchedule` Data Model (`inquisition/include/bitagile_consensus.h`)

Add a header-only, integer-only C++20 `bitagile::LifecycleScheduleTable` shared identically by `0003-bitagile-signet-runtime-params.patch` (`src/validation.cpp`, `src/rpc/blockchain.cpp`, `src/init.cpp`) and `inquisition/tests/inquisition_consensus_asan_test.cpp`:

- `struct SuiteSchedule`:
  - `int32_t s1_height{-1}` (`-1` = never scheduled)
  - `int32_t s2_height{-1}` (`-1` = never scheduled)
  - `bool has_canary{false}`
  - `std::array<uint8_t, 32> canary_pk_commit{}`
  - `int32_t canary_grace_blocks{2016}`
  - `int32_t canary_triggered_height{-1}`
- `ResolvePolicyAtHeight(int32_t height) -> BitAgilePolicyConfig`:
  - Computes `effective_s2 = min_defined(s2_height, canary_triggered_height >= 0 ? canary_triggered_height + canary_grace_blocks : -1)`.
  - If `effective_s2 >= 0 && height >= effective_s2` -> `BITAGILE_STATE_DISABLED_S2`.
  - Else if `s1_height >= 0 && height >= s1_height` -> `BITAGILE_STATE_ISOLATED_S1`.
  - Else -> `BITAGILE_STATE_ACTIVE_S0`.
- Reorg safety: `OnDisconnectBlock(int32_t disconnected_height)` resets `canary_triggered_height = -1` whenever `canary_triggered_height >= disconnected_height`.

## Multi-Stage Reproducible `Dockerfile.signet`

1. **Stage 1 (`rust-verifier`)**: Pinned Debian Bookworm + Rust toolchain builds `libbitagile_verify.a` with `cargo build --release --locked --offline -p bitagile-ffi` and writes `/out/libbitagile_verify.a.sha256`.
2. **Stage 2 (`inquisition-builder`)**: Checks out Bitcoin Inquisition `3db09a1b5821b049af295091055c39e0f80846c7`, applies `0001`, `0002`, `0003`, passes `-DBITAGILE_PREBUILT_LIB=/out/libbitagile_verify.a` to CMake (`-DBUILD_GUI=OFF -DENABLE_WALLET=ON`), compiles `bitcoind`, `bitcoin-cli`, `bitcoin-tx`, and `bitcoin-util` (needed for Signet `grind`), and emits `/out/SHA256SUMS`.
3. **Stage 3 (`signet-runtime`)**: Minimal non-root runtime image exposing P2P (`38333`) and RPC (`38332`) plus `contrib/signet/miner`.
