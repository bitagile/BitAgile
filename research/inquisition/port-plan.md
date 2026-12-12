# Sprint 3′ Concrete Port Plan: BIP-360 (`P2MR`) and BitAgile Consensus Layer on Bitcoin Inquisition `29.x`

- **Target Upstream Base**: `bitcoin-inquisition/bitcoin` branch `29.x` (`v29.4-inq`, commit `3db09a1b5821b049af295091055c39e0f80846c7`)
- **Downstream Consumer**: `.trellis/tasks/12-09-r3-inquisition-deployment`
- **Two-Track Delivery Strategy**:
  - **Part `(a)` (Steps A1–A5)**: Pure C++20 BIP-360 v0.13.0 (`P2MR`) Heretical Deployment (`DEPLOYMENT_P2MR`) with zero Rust/BitAgile coupling — suitable for upstream submission to `bitcoin-inquisition/bitcoin`.
  - **Part `(b)` (Steps B1–B6)**: Stacked branch adding `crates/bitagile-ffi` (`libbitagile_verify.a`), `0xc2`/`0xc4` (or `0xc8`/`0xca` collision-free mode) `OP_CHECKAGILESIG` verification, deployment-controlled `S0/S1/S2` suite states, transaction-level `S1` drain-only output enforcement, and block-level `80,000 VCU` accounting for the public BitAgile Signet.

## Part `(a)`: Porting BIP-360 (`P2MR` v0.13.0) to Bitcoin Inquisition `29.x`

### Step A1 — Register `P2MR` Heretical Deployment via BINANA

- **Goal**: Wire `DEPLOYMENT_P2MR`, `SCRIPT_VERIFY_P2MR`, and `SCRIPT_VERIFY_DISCOURAGE_P2MR` into Inquisition's 64-bit `binana.py` code-generation pipeline across Signet (`period = 432`), Regtest (`ALWAYS_ACTIVE`, `period = 144`), and Mainnet (`NEVER_ACTIVE`).
- **Files Touched**:
  - `src/binana/p2mr.json` (new: `"binana": [2024, 360, 0]`, `"deployment": "P2MR"`, `"scriptverify": true`, `"scriptverify_discourage": true`)
- **Estimated Size & Effort**: `+10` LOC; **0.25 engineer-day**.
- **Dependencies**: Clean Inquisition `29.x` build environment (`cmake -B build && cmake --build build -j8`).
- **Acceptance Test**:
  - `cmake --build build --target generate_binana_info` succeeds; generated `build/src/binana.h` contains `DEPLOYMENT_P2MR`, `SCRIPT_VERIFY_P2MR`, `SCRIPT_VERIFY_DISCOURAGE_P2MR`, and `INQ_CONSENSUS_CHECKS` wiring; `bitcoin-cli -regtest getdeploymentinfo` lists `"p2mr"` with `"type": "heretical"` and `"active": true`, while `-signet` lists `"status": "defined"` / `"started"`.

### Step A2 — Implement BIP-360 v0.13.0 Consensus Verification & Sighash Midstate Init

- **Goal**: Add Witness v2 (34-byte `OP_2 OP_PUSHBYTES_32 <32-byte Merkle root>`) consensus validation in `VerifyWitnessProgram()` and BIP-341/342 sighash precomputation in `PrecomputedTransactionData::Init()`, implementing `bitcoin/bips@c1adae92` (v0.13.0, where depth-0 `m = 0` executes its leaf script normally).
- **Files Touched**:
  - `src/script/script_error.h`, `src/script/script_error.cpp` (add `SCRIPT_ERR_P2MR_WRONG_CONTROL_SIZE`, `SCRIPT_ERR_P2MR_CONTROL_BIT`, `SCRIPT_ERR_P2MR_ANNEX_ONLY`)
  - `src/script/interpreter.h`, `src/script/interpreter.cpp` (`ComputeP2MRMerkleRoot()`, `PrecomputedTransactionData::Init()` Witness v2 recognition, `VerifyWitnessProgram()` `witversion == 2 && program.size() == 32 && !is_p2sh` branch)
- **Estimated Size & Effort**: `~120` LOC (adapted from MIT-licensed `jeanpablojp/bitcoin@31bea03d` with Heretical flag gating); **0.75 engineer-day**.
- **Dependencies**: Step A1.
- **Acceptance Test**:
  - Unit tests in `build/bin/test_bitcoin --run_test=script_tests` verify:
    1. Pre-activation (`SCRIPT_VERIFY_P2MR` unset): Witness v2 succeeds at consensus when `DISCOURAGE_*` flags are clear, and fails with `SCRIPT_ERR_DISCOURAGE_P2MR` / `SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM` when discouragement flags are set.
    2. Post-activation (`SCRIPT_VERIFY_P2MR` set): `c[0] & 1 == 0` fails with `SCRIPT_ERR_P2MR_CONTROL_BIT`; `len(control) != 1 + 32*m` or `m > 128` fails with `SCRIPT_ERR_P2MR_WRONG_CONTROL_SIZE`; 2-item witness ending in `0x50` annex fails; depth `0 <= m <= 128` `0xc0` scripts execute normally under `SigVersion::TAPSCRIPT` (rejecting unsigned depth-0 `OP_CHECKSIG`); unknown even leaf versions succeed unless `SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION` is set.

### Step A3 — Wire Policy, Standardness, Solver, and Bech32m Address Recognition

- **Goal**: Classify Witness v2 32-byte programs in `Solver()`, enable BIP-350 Bech32m `bc1z`/`tb1z`/`bcrt1z` encoding/decoding, and mirror Taproot's witness standardness limits (`MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE = 80` for `0xc0`, annex non-standard) when `DEPLOYMENT_P2MR` is active while preserving pre-activation mempool discouragement on unactivated networks.
- **Files Touched**:
  - `src/addresstype.h`, `src/addresstype.cpp` (`WitnessV2P2MR`)
  - `src/script/solver.h`, `src/script/solver.cpp` (`TxoutType::WITNESS_V2_P2MR`)
  - `src/key_io.cpp`, `src/outputtype.cpp`, `src/rpc/util.cpp`
  - `src/policy/policy.h`, `src/policy/policy.cpp` (`IsStandard()`, `IsWitnessStandard()`)
- **Estimated Size & Effort**: `~105` LOC; **0.5 engineer-day**.
- **Dependencies**: Step A2.
- **Acceptance Test**:
  - `build/bin/test_bitcoin --run_test=script_standard_tests,key_io_tests` passes, verifying Bech32m round-trips (`bc1z...`, `tb1z...`, `bcrt1z...`), `IsWitnessStandard` 80-byte item & annex rejection for `0xc0`, and pre-activation mempool rejection when `DEPLOYMENT_P2MR` is not active.

### Step A4 — Vendor Upstream BIP-360 v0.13.0 JSON Vectors & C++ Vector Harness

- **Goal**: Vendor `p2mr_construction.json`, `p2mr_pqc_construction.json`, and `p2mr_spending.json` pinned to `bitcoin/bips@c1adae92e056679a24d0849d46a9909e5f3cbf93` and verify every construction and spending vector through Inquisition's `VerifyScript`.
- **Files Touched**:
  - `src/test/data/p2mr_construction.json`, `src/test/data/p2mr_pqc_construction.json`, `src/test/data/p2mr_spending.json`
  - `src/test/p2mr_vector_tests.cpp`
  - `src/test/CMakeLists.txt`
- **Estimated Size & Effort**: `~330` C++ LOC + `2,167` JSON lines; **0.5 engineer-day**.
- **Dependencies**: Step A2, Step A3, Sprint 1D pinned vector provenance (`tests/vectors/bip360/PROVENANCE.md` in PR #28).
- **Acceptance Test**:
  - `ctest --test-dir build -R p2mr_vector_tests --output-on-failure` exits `0`, passing `9/9` construction cases, `7/7` PQC construction cases, and `23/23` spending cases (`12` valid inputs across all `7` sighash modes + `11` invalid witnesses including `p2mr_spend_depth_zero_missing_signature`).

### Step A5 — Add Heretical Lifecycle Functional Test (`feature_p2mr.py`)

- **Goal**: Prove end-to-end block and mempool consensus behavior across Heretical Deployment state transitions (`DEFINED -> STARTED -> LOCKED_IN -> ACTIVE -> DEACTIVATING -> ABANDONED`) on regtest/signet.
- **Files Touched**:
  - `test/functional/feature_p2mr.py` (new)
  - `test/functional/test_runner.py`
- **Estimated Size & Effort**: `~580` Python LOC; **0.75 engineer-day**.
- **Dependencies**: Steps A1–A4.
- **Acceptance Test**:
  - `build/test/functional/feature_p2mr.py` exits `0`, testing: (1) pre-activation mempool rejection & anyone-can-spend block compatibility; (2) BINANA `signal_activate` transition to `ACTIVE`; (3) valid multi-leaf and depth-0 `P2MR` spends across all sighash flags; (4) consensus block rejection (`blk-bad-inputs`) of invalid control blocks, parity bit `0`, and bad Merkle roots; (5) BINANA `signal_abandon` rollback to `ABANDONED`.

## Part `(b)`: Layering BitAgile Post-Quantum Leaves, `S0/S1/S2` Lifecycle, and VCU Budget

### Step B1 — Create `crates/bitagile-ffi` Static Library & C Header

- **Goal**: Expose a zero-panic, deterministic C ABI (`libbitagile_verify.a` + `include/bitagile_verify.h`) over Sprint 1A's `crates/agile-primitives` (`ML-DSA-44` `0x03`, `ML-DSA-65` `0x04`, `SLH-DSA-SHA2-128s` `0x12`), returning verification status and per-algorithm `VCU` cost (including calibrated `SLH-DSA-SHA2-128s` VCU from reference-machine microbenchmarks).
- **Files Touched (BitAgile repo -> vendored/linked into Inquisition fork)**:
  - `Cargo.toml`, `crates/bitagile-ffi/Cargo.toml`, `crates/bitagile-ffi/src/lib.rs`, `crates/bitagile-ffi/include/bitagile_verify.h`
  - `crates/bitagile-ffi/tests/ffi_smoke.rs`
- **Estimated Size & Effort**: `~260` Rust/C LOC; **0.75 engineer-day**.
- **Dependencies**: Sprint 1A `crates/agile-primitives` (PR #25) and Sprint 1D `crates/agile-p2mr-wallet` (PR #28).
- **Acceptance Test**:
  - `cargo test -p bitagile-ffi` passes NIST FIPS 204/205 valid/tampered signature checks, cross-checks `leaf_version` vs `alg_tag` domain separation, verifies `catch_unwind` returns an error code instead of unwinding across `extern "C"`, and produces `target/release/libbitagile_verify.a`.

### Step B2 — Integrate `libbitagile_verify.a` into Inquisition CMake Build

- **Goal**: Link `bitagile_verify` into `bitcoin_consensus` and `bitcoinkernel` following the PR #115 (`BitcoinSimplicity`) static-library pattern, supporting both local offline `cargo build --release --locked` and `-DBITAGILE_PREBUILT_LIB=...`.
- **Files Touched**:
  - `cmake/bitagile_rust.cmake` (new)
  - `CMakeLists.txt`, `src/CMakeLists.txt`, `src/kernel/CMakeLists.txt`
  - `src/binana/bitagile.json` (new Heretical Deployment `DEPLOYMENT_BITAGILE`)
- **Estimated Size & Effort**: `~95` CMake/JSON LOC; **0.5 engineer-day**.
- **Dependencies**: Step A5, Step B1.
- **Acceptance Test**:
  - Clean `cmake -B build && cmake --build build -j8` compiles `bitcoind`, `bitcoin-cli`, and `test_bitcoin` with zero linker warnings on macOS (`arm64`) and Linux (`x86_64`), and `test_bitcoin` calls `bitagile_verify_version()` in a smoke unit test.

### Step B3 — Add `0xc2`/`0xc4` (and Collision-Safe `0xc8`/`0xca`) P2MR Leaf Dispatch & `OP_CHECKAGILESIG`

- **Goal**: Extend Witness v2 `VerifyWitnessProgram()` and `EvalScript()` to execute BitAgile lattice and hash-only P2MR leaves when `SCRIPT_VERIFY_BITAGILE` is active, lifting the per-item witness stack push limit to `16,384` bytes inside agile P2MR leaves only, evaluating `OP_CHECKAGILESIG` via `bitagile_verify_sig()`, and supporting configurable leaf version constants so standalone BitAgile Signet uses `(0xc2, 0xc4)` while co-deployment with BIP-441 PR #119 can switch to `(0xc8, 0xca)`.
- **Files Touched**:
  - `src/script/bitagile.h` (new: suite IDs, configurable leaf constants, `16,384 B` agile item cap)
  - `src/script/interpreter.h`, `src/script/interpreter.cpp`, `src/script/script_error.{h,cpp}`
  - `src/policy/policy.cpp` (raise `IsWitnessStandard` item cap for active agile P2MR leaves)
  - `src/test/bitagile_script_tests.cpp`
- **Estimated Size & Effort**: `~280` C++ prod LOC + `~320` test LOC; **1.5 engineer-days**.
- **Dependencies**: Step B2, Sprint 1C/1D test vectors (`sprint1_p2mr_vectors.json` from PR #27).
- **Acceptance Test**:
  - `ctest --test-dir build -R bitagile_script_tests` exits `0`, verifying valid and tampered `0xc0` Schnorr, `0xc2` `ML-DSA-44` (`2,420 B` sig + `1,312 B` pk), and `0xc4` `SLH-DSA-SHA2-128s` (`7,856 B` sig + `32 B` pk) spends on identical 3-leaf `P2MR` outputs generated by `crates/agile-p2mr-wallet`, while confirming `0xc0` leaves still enforce the 520-byte / 80-byte Tapscript limits.

### Step B4 — Implement Per-Suite `S0 / S1 / S2` Lifecycle State & Canary Fast-Track

- **Goal**: Add per-suite lifecycle state scheduling (`S0`, `S1`, `S2`) and on-chain canary fast-track triggers to `Consensus::Params`, enforceable across both `SUITE_SECP256K1` (all legacy ECDSA/Schnorr + `P2TR` + `P2MR 0xc0`) and agile P2MR suites (`0xc2`/`0xc4`), with `-bitagilelifecycle=<suite>:<s1_h>:<s2_h>` runtime configuration for regtest/signet testing.
- **Files Touched**:
  - `src/consensus/params.h`, `src/kernel/chainparams.cpp`
  - `src/script/interpreter.cpp` (`EvalChecksig`, `VerifyWitnessProgram` `P2TR` key-path & `P2MR` leaf checks returning `SCRIPT_ERR_SUITE_DISABLED` in `S2` and tagging `m_used_s1_suite` + surcharge in `S1`)
  - `src/validation.cpp` (canary trigger detection on block connect/disconnect)
  - `src/test/bitagile_lifecycle_tests.cpp`
- **Estimated Size & Effort**: `~310` C++ prod LOC + `~280` test LOC; **1.5 engineer-days**.
- **Dependencies**: Step B3, Track L `docs/bips/bip-suite-lifecycle.mediawiki` (PR #29).
- **Acceptance Test**:
  - Unit tests verify: (1) `S0 -> S1 -> S2` scheduled transitions; (2) `S0 -> S2` emergency transition `canary_grace_blocks` after confirming a valid canary witness (and clean rollback on block disconnect/reorg); (3) in `S2` for `SUITE_SECP256K1`, `P2PK` / `P2WPKH` / `P2TR` key-path and `P2MR 0xc0` bare spends fail with `SCRIPT_ERR_SUITE_DISABLED`, while spending the sibling `0xc2` or `0xc4` leaf of the exact same `P2MR` UTXO succeeds in `S0`!

### Step B5 — Enforce Transaction-Level `S1` Drain-Only Rule & `S2` CDR Rescue Hook

- **Goal**: Enforce the transaction-level Witness v2+ **Drain-Only Output Rule** whenever any input resolves to an `S1` suite (or `S2` Commit-Delay-Reveal reveal), plus prototype `S2` CDR commitment validation (`TaggedHash("BIP-Lifecycle/CDR-v1", outpoint || txid)`) rejecting bare-key exposed prevouts (`P2PK`, `P2MS`, `P2TR` key-path, and flagged reused scripts).
- **Files Touched**:
  - `src/validation.cpp` (`PrecomputeDrainCompliance(tx)`, atomic flag check inside `CScriptCheck::operator()()` and `CheckInputScripts()`, CDR commitment maturity lookup)
  - `src/policy/policy.cpp` (early mempool rejection of non-drain `S1` transactions)
  - `src/test/bitagile_drain_cdr_tests.cpp`
- **Estimated Size & Effort**: `~260` C++ prod LOC + `~300` test LOC; **1.5 engineer-days**.
- **Dependencies**: Step B4.
- **Acceptance Test**:
  - Unit and mempool tests verify: (1) an `S1` input paying `P2WPKH`, `P2TR`, or 100%-`OP_RETURN` fails consensus (`bad-txns-s1-drain-output` / `SCRIPT_ERR_INVALID_S1_DRAIN_OUTPUT`); (2) an `S1` input paying `P2MR` (`Witness v2`) + optional `OP_RETURN` succeeds; (3) in `S2`, an unexposed `P2WPKH` output fails bare-spend, succeeds after a `CDR_DELAY`-matured commitment paying `P2MR`, and a `P2PK` or `P2TR` key-path output is rejected even with a CDR commitment (exposed-output freeze rule).

### Step B6 — Enforce Block-Level `80,000 VCU` Budget & End-to-End 4-Epoch Crisis Functional Test

- **Goal**: Enforce `MAX_BLOCK_VCU = 80,000` atomically across parallel `CScriptCheck` threads in `Chainstate::ConnectBlock()` and `BlockAssembler::addPackageTxs()`, and mirror Sprint 1C's 4-epoch crisis rehearsal end-to-end on a multi-node Inquisition regtest/signet network.
- **Files Touched**:
  - `src/consensus/consensus.h` (`MAX_BLOCK_VCU = 80'000`)
  - `src/validation.cpp` (`ConnectBlock` atomic `nBlockVcu` accumulation and `"bad-blk-vcu"` rejection)
  - `src/node/miner.cpp` (`BlockAssembler` VCU accounting)
  - `test/functional/feature_bitagile_lifecycle.py` (new)
  - `test/functional/test_runner.py`
- **Estimated Size & Effort**: `~140` C++ prod LOC + `~450` Python test LOC; **1.25 engineer-days**.
- **Dependencies**: Steps B1–B5.
- **Acceptance Test**:
  - `build/test/functional/feature_bitagile_lifecycle.py` exits `0`, executing:
    1. **Epoch 1 (`S0` all suites)**: Fund 3-leaf `P2MR` (`0xc0 + 0xc2 + 0xc4`) and legacy `P2WPKH`/`P2PK` outputs; spend `P2MR` cheaply via `0xc0` Schnorr (`10 VCU`).
    2. **Epoch 2 (`SECP256K1 = S1`)**: Verify legacy/`0xc0` spends paying `P2WPKH`/`P2TR` are rejected in both mempool and mined blocks, while drain spends into `P2MR` confirm with the `S1` VCU surcharge.
    3. **Epoch 3 (`SECP256K1 = S2`, `MLDSA44 = S0`)**: Verify bare `0xc0` and `P2PK` spends fail (`SCRIPT_ERR_SUITE_DISABLED`), unexposed `P2WPKH` rescues via matured CDR into `P2MR`, and the existing 3-leaf `P2MR` UTXO seamlessly spends via its `0xc2` `ML-DSA-44` leaf with zero address change.
    4. **Epoch 4 (`MLDSA44 = S2` via Canary Fast-Track, `SLHDSA = S0`)**: Confirm an on-chain lattice canary solution, advance `canary_grace_blocks`, verify `0xc2` fails (`SCRIPT_ERR_SUITE_DISABLED`), verify `0xc4` `SLH-DSA-SHA2-128s` sibling leaf still spends cleanly, and verify a synthetic block exceeding `80,000 VCU` is rejected with `bad-blk-vcu`.

## Effort Summary

| Phase | Steps | Est. Prod Code | Est. Test Code | Est. Schedule |
| :--- | :--- | :--- | :--- | :--- |
| **Part `(a)` — Upstreamable BIP-360 (`P2MR` v0.13.0)** | A1 – A5 | ~235 C++/JSON LOC | ~1,280 C++/Py LOC (+2,167 vector JSON lines) | **2.75 engineer-days** |
| **Part `(b)` — BitAgile FFI, Leaves, `S0/S1/S2` & VCU** | B1 – B6 | ~1,345 Rust/CMake/C++ LOC | ~1,400 Rust/C++/Py LOC | **7.0 engineer-days** |
| **Total C4 Implementation (`r3-inquisition-deployment`)** | **A1 – B6** | **~1,580 LOC** | **~2,680 LOC** | **~9.75 engineer-days (~2 weeks)** |
