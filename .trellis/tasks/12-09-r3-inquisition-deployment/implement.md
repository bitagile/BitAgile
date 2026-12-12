# Implement: Sprint 3′ (`12-09-r3-inquisition-deployment`)

## Allowed Paths
- `Cargo.toml`
- `Cargo.lock`
- `crates/bitagile-ffi/**`
- `inquisition/**`
- `.trellis/tasks/12-09-r3-inquisition-deployment/{design.md, implement.md, handoff.md}`

## Execution Steps

1. **Prerequisite Check**
   - Confirm branch `feat/r3-inquisition-deployment` is stacked on `feat/s1d-bip360-conformance` (`dae69f3`) and `cargo test --workspace --offline` passes.

2. **Build `crates/bitagile-ffi` (`libbitagile_verify.a`)**
   - Add `"crates/bitagile-ffi"` to workspace `Cargo.toml` and expose `agile-p2mr-wallet` in `[workspace.dependencies]`.
   - Implement `crates/bitagile-ffi/src/lib.rs` with `[lib] name = "bitagile_verify"`, `crate-type = ["staticlib", "rlib"]`, enforcing all 6 rules of Spec 04 §3.2 (`catch_unwind` returning `-1`, non-null + `<= 65,536` byte bounds checks before `slice::from_raw_parts`, `subtle::ConstantTimeEq`, `#![deny(clippy::float_arithmetic, clippy::unwrap_used, clippy::expect_used)]`, zero second cryptographic implementation, and `(0xc2, 0xc4)` / `(0xc8, 0xca)` leaf profiles).
   - Write `inquisition/include/bitagile_ffi.h` matching the exact C ABI structs, constants, and function signatures.
   - Add Rust integration tests in `crates/bitagile-ffi/tests/ffi_tests.rs` covering valid/tampered `0xc0`/`0xc2`/`0xc4` spends, `(0xc8, 0xca)` collision-free mode, `S0/S1/S2` transitions, `S1` Drain-Only Output Rule, `80,000 VCU` ceiling, null/oversized pointers, and `catch_unwind` returning `-1`.

3. **Create Bitcoin Inquisition `29.x` Deployment Artifacts (`inquisition/`)**
   - Write BINANA definitions `inquisition/binana/p2mr.json` (`BIN-2024-0360-000`, `DEPLOYMENT_P2MR`) and `inquisition/binana/bitagile.json` (`BIN-2026-0361-000`, `DEPLOYMENT_BITAGILE`).
   - Write CMake integration module `inquisition/cmake/bitagile_rust.cmake` (supporting both offline `cargo build --release --locked` and `-DBITAGILE_PREBUILT_LIB=...`).
   - Generate and validate two clean, stacked unified patches against Bitcoin Inquisition `29.x` (`3db09a1b5821b049af295091055c39e0f80846c7`):
     - `inquisition/patches/0001-bip360-p2mr-v0.13-heretical.patch` (Part `(a)` upstream-ready pure C++20 BIP-360 v0.13.0 `P2MR` deployment — **do NOT open an upstream PR on `bitcoin-inquisition/bitcoin`**).
     - `inquisition/patches/0002-bitagile-ffi-lifecycle-vcu.patch` (Part `(b)` BitAgile FFI integration, `OP_CHECKAGILESIG`, `(0xc2,0xc4)`/`(0xc8,0xca)` leaf dispatch, `S0/S1/S2` suite states, `S1` Drain-Only Output Rule, and `80,000 VCU` block cap).
   - Document build, patch-application, Signet node configuration, and upstream review steps in `inquisition/README.md`.

4. **C++20 AddressSanitizer + UndefinedBehaviorSanitizer Consensus & Vector Gate**
   - Write `inquisition/tests/inquisition_consensus_asan_test.cpp` and `inquisition/scripts/verify_asan_ubsan.sh`.
   - Compile with `clang++ -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror` linked against `target/release/libbitagile_verify.a`.
   - Verify:
     1. All `38` vendored BIP-360 v0.13.0 vectors (`p2mr_construction.json`, `p2mr_pqc_construction.json`, `p2mr_spending.json`) pass across the C++ -> Rust FFI boundary;
     2. Golden vectors in `tests/vectors/sprint1_p2mr_vectors.json` match byte-for-byte;
     3. Signet consensus harness rejects `S1` spends to non-`P2MR` outputs (`BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT`) and mines `S1` drains into Witness v2 `P2MR`;
     4. 4-epoch `S0 -> S1 -> S2` crisis failover (`0xc0 -> 0xc2 -> 0xc4`), `(0xc8, 0xca)` profile, `> 80,000 VCU` block rejection, null/oversized pointers, and `bitagile_ffi_self_test_catch_unwind(1) == -1` complete with **0 ASan/UBSan warnings and 0 leaks**;
     5. Both `0001` and `0002` patches pass `git apply --check` on Inquisition `29.x` (`3db09a1`) and `src/binana.py` codegen succeeds.

5. **Handoff & Git Hygiene**
   - Write the 7-section `.trellis/tasks/12-09-r3-inquisition-deployment/handoff.md` recording `libbitagile_verify.a` SHA-256, patch verification results, and ASan/UBSan outputs.
   - Verify `git status` stages only allowed paths and commit with DCO (`Signed-off-by: isaac.liu <tearsofphoenix@icloud.com>`).
