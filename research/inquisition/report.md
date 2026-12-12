# Sprint 3′ Research Report: Bitcoin Inquisition Status, BIP-360 Landscape, and BitAgile Integration Design

- **Date**: 2026-12-12
- **Scope**: Component C4 (`docs/roadmap.md` §2) — Part `(a)` porting BIP-360 (`P2MR`) to Bitcoin Inquisition, and Part `(b)` layering BitAgile post-quantum leaf versions (`0xc2`/`0xc4`), `S0/S1/S2` lifecycle enforcement, and `VCU` block budgeting via a Rust static FFI library.
- **Primary sources inspected**:
  - Bitcoin Inquisition repository (`29.x` branch at commit `3db09a1b5821b049af295091055c39e0f80846c7`): https://github.com/bitcoin-inquisition/bitcoin
  - BINANA registry (`main` branch): https://github.com/bitcoin-inquisition/binana
  - Upstream BIP-360 (`master` at commit `c1adae92e056679a24d0849d46a9909e5f3cbf93`): https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
  - Regtest BIP-360 implementation journal (`main` at commit `ff0c0c3b35504be95ad0fc94d89a76d5076aeaec`): https://github.com/jeanpablojp/bitcoin-p2mr
  - Regtest BIP-360 Bitcoin Core fork (`p2mr-regtest` at commit `31bea03dbcc22ae56936fa4bd76de64649036e58`): https://github.com/jeanpablojp/bitcoin/tree/p2mr-regtest

## Q1. Bitcoin Inquisition Status and Heretical Deployment Framework

### 1.1 Active Branch and Release History

- **Default branch**: `29.x` (`HEAD` commit `3db09a1b5821b049af295091055c39e0f80846c7` in https://github.com/bitcoin-inquisition/bitcoin, merging PR [#117](https://github.com/bitcoin-inquisition/bitcoin/pull/117) `"Include patches up to 29.4"` on `2026-07-22`). Historical major branches remain published for `23.0`, `24.0`, `25.x`, `26.x`, `27.x`, and `28.x`.
- **Latest release**: **`v29.4-inq`** (tagged `2026-07-22T22:46:55Z` on `29.x`, rebasing Inquisition onto Bitcoin Core 29.4).
- **Preceding 29.x releases**:
  - `v29.2-inq` (`2026-02-07T12:08:36Z`) — shipped BIP 54 Consensus Cleanup and activated it on the default Inquisition signet (mailing-list announcement: https://groups.google.com/g/bitcoindev/c/wOVjJoLDWfA).
  - `v29.1-inq` (`2025-09-30`) — initial `29.x` release incorporating BIP 118, BIP 119, BIP 347, BIP 348, and BIP 349.

### 1.2 Deployments on `29.x` (Active, Defined, Pending, and Retired Mechanics)

Inquisition separates **buried baseline deployments** (`enum Consensus::BuriedDeployment` in `src/consensus/params.h:27-35`: `HEIGHTINCB`, `CLTV`, `DERSIG`, `CSV`, `SEGWIT`, `TAPROOT`, all active from height `1` on Signet in `src/kernel/chainparams.cpp:516-522`) from **Heretical Deployments** declared via JSON descriptors under `src/binana/` in `bitcoin-inquisition/bitcoin@3db09a1`:

| Deployment Name | Clone File Path | BINANA Tuple `[Y, N, R]` | Proposal / Opcode | `29.x` Codebase & Signet Status |
| :--- | :--- | :--- | :--- | :--- |
| `ANYPREVOUT` | `src/binana/anyprevout.json` | `[2016, 118, 0]` | BIP 118 (`SIGHASH_ANYPREVOUT`) | Merged ([PR #84](https://github.com/bitcoin-inquisition/bitcoin/pull/84)); active on default signet (`start: 1625875200`, `timeout: 1941408000`) |
| `CHECKTEMPLATEVERIFY` | `src/binana/ctv.json` | `[2016, 119, 0]` | BIP 119 (`OP_CHECKTEMPLATEVERIFY = 0xb3`) | Merged ([PR #85](https://github.com/bitcoin-inquisition/bitcoin/pull/85)); active on default signet (`start: 1654041600`, `timeout: 1969660800`) |
| `OP_CAT` | `src/binana/op_cat.json` | `[2024, 1, 0]` | BIP 347 (`OP_CAT = 0x7e`) | Merged ([PR #83](https://github.com/bitcoin-inquisition/bitcoin/pull/83)); active on default signet |
| `CHECKSIGFROMSTACK` | `src/binana/checksigfromstack.json` | `[2024, 3, 2]` | BIP 348 (`OP_CHECKSIGFROMSTACK = 0xcc`) | Merged ([PR #87](https://github.com/bitcoin-inquisition/bitcoin/pull/87)); revision `002` active/signaled on `29.x` (revisions `000`/`001` retired via revision bump) |
| `INTERNALKEY` | `src/binana/internalkey.json` | `[2024, 4, 0]` | BIP 349 (`OP_INTERNALKEY = 0xcb`) | Merged ([PR #86](https://github.com/bitcoin-inquisition/bitcoin/pull/86)) in `29.x` |
| `CONSENSUSCLEANUP` | `src/binana/consensuscleanup.json` | `[2025, 1, 0]` | BIP 54 (`Consensus Cleanup`, `scriptverify: false`) | Merged ([PR #99](https://github.com/bitcoin-inquisition/bitcoin/pull/99), [#110](https://github.com/bitcoin-inquisition/bitcoin/pull/110)); activated on signet in `v29.2-inq` |
| `TEMPLATEHASH` | `src/binana/templatehash.json` | `[2026, 1, 0]` | BIP 446 (`OP_TEMPLATEHASH = 0xce`) | Merged `2026-05-07` ([PR #100](https://github.com/bitcoin-inquisition/bitcoin/pull/100)) into `29.x` (shipped in `v29.4-inq`) |

Three additional soft-fork PRs are currently **open** against `29.x`:
- [PR #102](https://github.com/bitcoin-inquisition/bitcoin/pull/102): BIP-443 `OP_CHECKCONTRACTVERIFY` (`BIN-2026-0002`).
- [PR #115](https://github.com/bitcoin-inquisition/bitcoin/pull/115): Simplicity (`BIN-2026-0003`).
- [PR #119](https://github.com/bitcoin-inquisition/bitcoin/pull/119): BIP-440 & BIP-441 Script Restoration in **Tapleaf `0xc2`** (`BIN-2026-0441-000`).

**Retirement and abandonment mechanism**: Per `2024/BIN-2024-0002.md` in https://github.com/bitcoin-inquisition/binana, Inquisition supports rolling back or retiring an activated signet soft fork without hard-forking the chain. Mining a block in a 432-block signet period with `nVersion == signal_abandon` transitions an `ACTIVE` (or `LOCKED_IN`) deployment into `DEACTIVATING` for the next period and permanently into `ABANDONED` thereafter (or directly `STARTED -> ABANDONED`). Incompatible proposal revisions bump the 8-bit `revision` counter (as in `CHECKSIGFROMSTACK` `[2024, 3, 2]`) while miners abandon the superseded revision. Testnet4 was disabled on Inquisition in [PR #103](https://github.com/bitcoin-inquisition/bitcoin/pull/103); Inquisition targets **Signet** and **Regtest** (while Mainnet deployments are locked to `never = true` in `src/kernel/chainparams.cpp:179-181`).

### 1.3 Specific Files and C++ Classes Defining a Soft Fork

1. **`src/binana/<feature>.json` and `src/binana.py`** (`bitcoin-inquisition/bitcoin@3db09a1`):
   - CMake runs `src/binana.py` (custom target `generate_binana_info` in `src/CMakeLists.txt`) to generate `binana.h` and deployment JSON metadata from every descriptor in `src/binana/`.
   - Each descriptor specifies `"binana": [year, number, revision]`, `"deployment": "<NAME>"`, optional `"start"` / `"timeout"` (defaulting to `Jan 1 <year>` and `Jan 1 <year+10>`), `"scriptverify": bool`, `"scriptverify_discourage": bool`, and optional `"opcodes": { "<OPNAME>": "0x.." }`.
   - `src/binana.py` generates C macros (`INQ_DEPLOYMENTS`, `INQ_DEPLOYMENTS_SIGNET`, `INQ_DEPLOYMENTS_REGTEST`, `INQ_VERIFY_FLAGS`, `INQ_STANDARD_VERIFY_FLAGS`, `INQ_CONSENSUS_CHECKS`, `INQ_POLICY_CHECKS`, `INQ_OPCODES`, `INQ_SUCCESS_OPCODES`, `INQ_SCRIPTERR`), allocating 64-bit `script_verify_flags` bits downward from `(1ULL << 60)` (widened to 64 bits in [PR #95](https://github.com/bitcoin-inquisition/bitcoin/pull/95)).
2. **`Consensus::DeploymentPos` and `Consensus::HereticalDeployment` (`src/consensus/params.h:37-81`)**:
   - `enum DeploymentPos : uint16_t` expands `INQ_DEPLOYMENTS` before `MAX_VERSION_BITS_DEPLOYMENTS`.
   - `struct HereticalDeployment` stores `signal_activate`, `signal_abandon`, `nStartTime`, `nTimeout`, and `period` (`2016` default, overridden to `432` blocks ≈ 3 days on Signet and `144` blocks with `ALWAYS_ACTIVE` on Regtest).
3. **`SetupDeployment` and `CSignetParams` (`src/kernel/chainparams.cpp:91-116, 531-536, 603-605`)**:
   - Computes the 27-bit BINANA numeric ID:
     `binana_id = ((year % 32) << 22) | ((number % 16384) << 8) | (revision % 256)`
   - Derives exact block-header `nVersion` equality triggers:
     `signal_activate = 0x60000000 | binana_id` (`VERSIONBITS_TOP_ACTIVE | binana_id`) and `signal_abandon = 0x40000000 | binana_id` (`VERSIONBITS_TOP_ABANDON | binana_id`).
   - Supports runtime CLI overrides via `-vbparams=<deployment>:<start>:<timeout>[:<period>]` (`ApplyDeploymentOptions`) and `-renounce=<deployment>` (`RenounceDeployments`).
4. **`ThresholdState` and `AbstractThresholdConditionChecker` (`src/versionbits.h`, `src/versionbits.cpp:15-165`)**:
   - Implements the 6-state Heretical state machine (`DEFINED`, `STARTED`, `LOCKED_IN`, `ACTIVE`, `DEACTIVATING`, `ABANDONED`) and `AbstractThresholdConditionChecker::BINANA(year, number, revision)`. In `STARTED`, a single block within the 432-block signet period carrying `nVersion == signal_activate` locks in activation unless overridden by a `signal_abandon` block in the same period, enabling activation in 2 periods (`864` blocks, ~6 days).
5. **Flag Wiring (`src/deploymentinfo.cpp`, `src/deploymentstatus.h`, `src/validation.cpp:2372-2413`, `src/policy/policy.cpp`)**:
   - `VersionBitsDeploymentInfo` (`src/deploymentinfo.cpp`) exposes deployment names and `gbt_force` via `INQ_DEPLOYMENTS_GBT`.
   - `GetBlockScriptFlags()` (`src/validation.cpp:2372-2413`) expands `INQ_CONSENSUS_CHECKS`, setting `flags |= SCRIPT_VERIFY_<DEP>` whenever `DeploymentActiveAt(block_index, chainman, Consensus::DEPLOYMENT_<DEP>)` is true.

## Q2. Contribution Process and Past Deployment PRs

### 2.1 Merge Criteria and Maintainer Workflow

- **Primary maintainer**: Anthony Towns (`ajtowns`), author of `BIN-2024-0002`, who merges deployment PRs after specification stability and peer review ACKs from contributors (`darosior`, `instagibbs`, `w0xlt`, `bigspider`).
- **Observed requirements**:
  1. **Published specification & identifier**: Either an assigned BIP in `bitcoin/bips` or a BINANA specification submitted to https://github.com/bitcoin-inquisition/binana (`README.md` states identifiers are assigned liberally provided the proposal is non-spam, non-duplicate, and Bitcoin-related).
  2. **Strict activation gating**: All new consensus rules must be gated behind `DeploymentActiveAt(..., DEPLOYMENT_<NAME>)` / `SCRIPT_VERIFY_<NAME>`, keeping inactive/mainnet validation identical to upstream Bitcoin Core and guarding pre-activation mempool relay with `SCRIPT_VERIFY_DISCOURAGE_<NAME>`.
  3. **Conflict resolution**: Shared opcodes or tapleaf versions must not collide with active or in-flight Inquisition PRs.
  4. **Unit, vector, and functional tests**: C++ unit tests (`src/test/`, including published BIP JSON vectors) plus Python functional tests (`test/functional/`) exercising pre-activation, active, and abandoned states across Linux, macOS, and Windows CI.

### 2.2 Representative Deployment PRs

1. **[PR #99 — `BIP54 "Consensus Cleanup" implementation`](https://github.com/bitcoin-inquisition/bitcoin/pull/99)** (author: `darosior`, merged `2026-02-06` by `ajtowns`; vector follow-up in [PR #110](https://github.com/bitcoin-inquisition/bitcoin/pull/110)):
   - **Size**: `+6,621 / -175` lines across `37` files (`+20 / -5` in PR #110).
   - **Review history**: `35` issue comments and `209` inline review comments prior to merge and signet activation in `v29.2-inq`. Serves as the reference template for **transaction- and block-level consensus checks outside the script interpreter** (`"scriptverify": false` in `src/binana/consensuscleanup.json`).
2. **[PR #100 — `BIP446 "OP_TEMPLATEHASH" implementation`](https://github.com/bitcoin-inquisition/bitcoin/pull/100)** (author: `darosior`, merged `2026-05-07` by `ajtowns`):
   - **Size**: `+924 / -8` lines across `11` files.
   - **Review history**: `3` issue comments, `6` review comments, ACKed by `instagibbs` and `w0xlt`. Registered `BIN-2026-0001` via [`bitcoin-inquisition/binana#18`](https://github.com/bitcoin-inquisition/binana/pull/18) and deconflicted opcode `0xce` with PR #102. Ideal minimal template for a script soft fork.
3. **[PR #102 — `BIP-443 "OP_CHECKCONTRACTVERIFY" implementation`](https://github.com/bitcoin-inquisition/bitcoin/pull/102)** (author: `bigspider`, currently **OPEN**):
   - **Size**: `+1,647 / -41` lines across `19` files (`11` issue comments, `3` review comments; `BIN-2026-0002`). Demonstrates iterative review and opcode coordination across concurrent `29.x` PRs.

## Q3. Public BIP-360 Implementations, Test Vectors, and Upstream Activity

### 3.1 Upstream BIP-360 Specification and Official Test Vectors

- **Upstream spec status**: `bip-0360.mediawiki` (https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) advanced from v0.12.1 (`2026-07-24`) to **Version `0.13.0`** (`2026-12-04`, merged `2026-12-09` at commit `c1adae92e056679a24d0849d46a9909e5f3cbf93`, `bitcoin/bips` PR #2388).
  - **Key v0.13.0 change**: Reverted v0.12.0's depth-0 (`m = 0`, 1-byte control block) auto-success shortcut; depth-0 `P2MR` spends now execute their leaf script normally under BIP 342 rules.
- **Official reference implementation & JSON test vectors (`bitcoin/bips@c1adae92`)**:
  - Python reference code: `bip-0360/ref-impl/python/p2mr.py`.
  - Official JSON vector suites under `bip-0360/ref-impl/common/tests/data/`:
    1. `p2mr_construction.json` (`9` vectors: `7` valid construction trees + `2` error cases).
    2. `p2mr_pqc_construction.json` (`7` vectors with PQC-sized script leaves, fixed in [bitcoin/bips#2220](https://github.com/bitcoin/bips/pull/2220)).
    3. `p2mr_spending.json` (`23` spending cases: `12` valid inputs across `3` transactions covering all `7` sighash modes including a signed depth-0 `OP_CHECKSIG` leaf, plus `11` invalid witnesses including `p2mr_spend_depth_zero_missing_signature`; merged in [bitcoin/bips#2232](https://github.com/bitcoin/bips/pull/2232) and updated in `c1adae92`).

### 3.2 Public Bitcoin Core Implementation (`jeanpablojp/bitcoin` `p2mr-regtest`)

- **Repositories**:
  - Project journal & measurements (Delving Bitcoin thread: https://delvingbitcoin.org/t/bip-360-p2mr-implemented-in-bitcoin-core-on-regtest-vector-results-measurements-spec-feedback/2751): https://github.com/jeanpablojp/bitcoin-p2mr (`HEAD` `ff0c0c3b35504be95ad0fc94d89a76d5076aeaec`).
  - Bitcoin Core C++ fork: https://github.com/jeanpablojp/bitcoin/tree/p2mr-regtest (`HEAD` `31bea03dbcc22ae56936fa4bd76de64649036e58`, updated **`2026-12-09T19:52:21Z`** to match `bitcoin/bips@c1adae92` v0.13.0!).
- **License**: **MIT License** (`LICENSE` in `jeanpablojp/bitcoin-p2mr@ff0c0c3b` and Bitcoin Core MIT headers).
- **Base version**: Bitcoin Core `master` at merge-base `a2aab6df97d9f3e1186e8c3fc57ad909cc8aef9b` (`2026-07-27`, `30.x` cycle).
- **Diff size (`15` commits, `40` files, `+4,242 / -20` lines total)**:
  - Consensus (`src/script/interpreter.{h,cpp}`, `src/script/script_error.{h,cpp}`, `src/validation.cpp`): **`+100 / -6` lines**, including the critical `PrecomputedTransactionData::Init()` fix recognizing Witness v2 outputs so BIP-341/342 `SignatureHashSchnorr` midstates are initialized.
  - Policy & standardness (`src/policy/policy.{h,cpp}`): **`+27 / -1` lines**.
  - Solver, Bech32m `key_io`, `OutputType`, & RPC surfaces (`src/addresstype.{h,cpp}`, `src/key_io.cpp`, `src/script/solver.{h,cpp}`, `src/outputtype.cpp`, `src/rpc/*`): **`+51 / -1` lines** (+ `323` lines in optional regtest RPC helpers `src/rpc/p2mr.cpp`).
  - Tests & vendored vectors: `src/test/p2mr_vector_tests.cpp` (`325` lines), `src/test/script_tests.cpp` (`+280` lines), `src/test/script_standard_tests.cpp` (`+38 / -4` lines), `src/test/data/p2mr_*.json` (`2,167` lines), `test/functional/feature_p2mr.py` (`554` lines), and `test/functional/tool_p2mr_spend_vectors.py` (`535` lines).

### 3.3 Is Anyone Already Porting BIP-360 to Inquisition?

- **Search verification**:
  - `bitcoin-inquisition/bitcoin` PRs (`open`, `closed`, `merged`) queried via `gh pr list --repo bitcoin-inquisition/bitcoin --search "360 OR p2mr" --state all`: **Not found (`0` PRs)**.
  - `bitcoin-inquisition/bitcoin` Issues (`open`, `closed`) queried via `gh issue list --repo bitcoin-inquisition/bitcoin --search "360 OR p2mr" --state all`: **Not found (`0` issues)**.
  - `bitcoin-inquisition/binana` (`2016/`, `2024/`, `2025/`, `2026/`): **Not found (`0` BINANA entries for BIP-360 or P2TRv2)**.
- Neither BIP-360 nor the competing P2TRv2 proposal (https://groups.google.com/g/bitcoindev/c/p8AVEmAtWdA) has an open Inquisition PR or issue. Part `(a)` is unclaimed, and we should credit `jeanpablojp` and invite their review on any upstream submission.

## Q4. Porting Effort Estimate for Part `(a)`: BIP-360 on Inquisition `29.x`

### 4.1 Adaptations Required from `jeanpablojp/bitcoin@p2mr-regtest` to Inquisition `29.x`

1. **Heretical Deployment Gating**:
   - JP's prototype placed `SCRIPT_VERIFY_P2MR` unconditionally in mandatory mempool flags while gating block validation to regtest (`NOTES.md` documents this as regtest-only).
   - On Inquisition `29.x`, adding `src/binana/p2mr.json` (`"binana": [2024, 360, 0]`, `"deployment": "P2MR"`, `"scriptverify": true`, `"scriptverify_discourage": true`) lets `src/binana.py` generate `DEPLOYMENT_P2MR`, `SCRIPT_VERIFY_P2MR`, `SCRIPT_VERIFY_DISCOURAGE_P2MR`, `INQ_CONSENSUS_CHECKS` (`src/validation.cpp:2410`), and `INQ_POLICY_CHECKS`.
   - `VerifyWitnessProgram()` (`src/script/interpreter.cpp:2348`) and `IsWitnessStandard()` (`src/policy/policy.cpp`) must enforce BIP-360 v0.13.0 rules when `SCRIPT_VERIFY_P2MR` is set, reject Witness v2 in mempool policy when `SCRIPT_VERIFY_DISCOURAGE_P2MR` or `SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM` is set prior to activation, and preserve BIP 141 unknown-witness consensus pass-through when inactive.
2. **Core `30.x` -> `29.x` Backport**:
   - Minor context adjustments in `src/addresstype.{h,cpp}`, `src/script/solver.cpp`, and `src/policy/policy.cpp`. Because 64-bit `script_verify_flags` is already backported on Inquisition `29.x` ([PR #95](https://github.com/bitcoin-inquisition/bitcoin/pull/95)), no flag-width refactor is needed.

### 4.2 Files Touched and Effort Breakdown for `(a)`

| Subsystem | Files Touched on Inquisition `29.x` | Est. Diff (LOC) | Notes |
| :--- | :--- | :--- | :--- |
| Heretical deployment descriptor | `src/binana/p2mr.json` | `+8` | Generates `DEPLOYMENT_P2MR`, `SCRIPT_VERIFY_P2MR`, `DISCOURAGE_P2MR` via `src/binana.py` |
| Script interpreter & sighash init | `src/script/interpreter.{h,cpp}`, `src/script/script_error.{h,cpp}` | `+115 / -8` | `ComputeP2MRMerkleRoot`, `VerifyWitnessProgram` `witversion == 2`, `PrecomputedTransactionData::Init()` Witness v2 support, `SCRIPT_ERR_P2MR_*` |
| Policy & standardness | `src/policy/policy.{h,cpp}`, `src/validation.cpp` | `+45 / -5` | Activation-aware Witness v2 standardness (80-byte `0xc0` item cap, annex non-standard) |
| Solver & Bech32m address I/O | `src/addresstype.{h,cpp}`, `src/script/solver.{h,cpp}`, `src/key_io.cpp`, `src/outputtype.cpp`, `src/rpc/util.cpp` | `+60 / -4` | `WitnessV2P2MR` destination (`bc1z` / `tb1z` / `bcrt1z`), `decodescript` / `validateaddress` |
| C++ unit & official vector tests | `src/test/CMakeLists.txt`, `src/test/p2mr_vector_tests.cpp`, `src/test/script_tests.cpp`, `src/test/script_standard_tests.cpp`, `src/test/data/p2mr_*.json` | `+660` C++ + `2,167` JSON | Executes all `39` official v0.13.0 construction, PQC, and spending vectors via `VerifyScript` |
| Functional tests | `test/functional/feature_p2mr.py`, `test/functional/test_runner.py` | `+620` | Tests `DEFINED -> STARTED -> LOCKED_IN -> ACTIVE -> DEACTIVATING -> ABANDONED` on signet/regtest |
| **Total Part `(a)`** | **~19–22 files** | **~230 prod LOC + ~1,280 test LOC (+2,167 JSON lines)** | **2.5–3 engineer-days** |

- **Confidence**: **High (85–90%)**, backed by JP's v0.13.0-updated MIT fork (`31bea03d`) and our Sprint 1D Rust conformance suite (`crates/agile-p2mr-wallet`).

## Q5. Integration Design for Part `(b)`: BitAgile Rules and Rust FFI on Inquisition

### 5.1 Critical Finding: Tapleaf `0xc2` Collision with Open Inquisition PR #119

Open Inquisition [PR #119 (`BIN-2026-0441-000`)](https://github.com/bitcoin-inquisition/bitcoin/pull/119) implements **BIP-440 & BIP-441 (Script Restoration)** in **Tapleaf `0xc2`**, colliding with BitAgile Spec 01 v0.3.0's `LEAF_VERSION_LATTICE = 0xc2`.
- **Mitigation**:
  1. Isolate BitAgile's leaf constants in `src/script/bitagile.h`, defaulting to `(0xc2, 0xc4)` per Spec 01 v0.3.0 on standalone BitAgile Signet while offering a collision-free `(0xc8, 0xca)` configuration when co-deployed with BIP-441.
  2. Scope BitAgile leaf execution strictly to **Witness v2 (`P2MR`)** (`witversion == 2 && (flags & SCRIPT_VERIFY_BITAGILE)`), leaving Witness v1 (`P2TR`) untouched.
  3. Flag `0xc2/0xc4 -> 0xc8/0xca` renumbering for a future Spec 01 v0.3.1 update.

### 5.2 Leaf Versions `0xc2`/`0xc4` and `OP_CHECKAGILESIG` via Rust C-FFI

- **Rust FFI crate (`crates/bitagile-ffi`, `crate-type = ["staticlib"]`)**:
  - Exposes an `extern "C"` wrapper around Sprint 1A's `crates/agile-primitives` (`ML-DSA-44` `0x03`, `ML-DSA-65` `0x04`, `SLH-DSA-SHA2-128s` `0x12`), catching any panic with `std::panic::catch_unwind`:
    `int32_t bitagile_verify_sig(uint8_t leaf_version, uint8_t alg_tag, const uint8_t* pk, size_t pk_len, const uint8_t* msg32, const uint8_t* sig, size_t sig_len, uint32_t* out_vcu_cost);`
- **Interpreter hook (`src/script/interpreter.cpp`)**:
  - Inside `VerifyWitnessProgram()` (`witversion == 2`), when `leaf_version` matches `LEAF_VERSION_AGILE_LATTICE` or `LEAF_VERSION_AGILE_HASH` and `SCRIPT_VERIFY_BITAGILE` is set:
    1. Raise the stack element size cap **solely inside agile P2MR leaves** from `520` bytes to `MAX_AGILE_WITNESS_ITEM_SIZE = 16,384` bytes (`ML-DSA-44` sigs are `2,420 B`; `SLH-DSA-SHA2-128s` sigs are `7,856 B`).
    2. Evaluate `OP_CHECKAGILESIG`: pop `(alg_tag, pubkey, sig)`, check `alg_tag` matches `leaf_version`, compute the 32-byte BIP-342 `SignatureHashSchnorr(execdata, ...)` (committing to `m_tapleaf_hash`), call `bitagile_verify_sig(...)`, and record `out_vcu_cost` plus the resolved `AgileSuiteId` in `ScriptExecutionData`.

### 5.3 Suite Lifecycle State (`S0 / S1 / S2`) as Deployment-Controlled Parameters

- Extend `Consensus::Params` (`src/consensus/params.h`) with per-suite `SuiteLifecycleSchedule` entries (`SECP256K1`, `MLDSA44`, `MLDSA65`, `SLHDSA_SHA2_128S`) holding `s1_activation_height`, `s2_activation_height`, `s1_vcu_surcharge`, `canary_grace_blocks`, and optional `canary_challenge_pubkey`, configurable on signet/regtest via `-bitagilelifecycle=<suite>:<s1_height>:<s2_height>` and fast-tracked by on-chain canary proofs.
- Whenever any classical (`EvalChecksig`, `P2TR` key-path, `0xc0` tapscript) or agile (`0xc2`/`0xc4`) signature check executes:
  - In `S2` (without matured CDR authorization): fail immediately with `SCRIPT_ERR_SUITE_DISABLED`.
  - In `S1`: add `s1_vcu_surcharge` to `execdata.m_agile_vcu_cost` and set `execdata.m_used_s1_suite = true`.

### 5.4 Transaction-Level `S1` Drain-Only Output Rule

- Enforced outside single-input `EvalScript` in `src/validation.cpp` (`ConnectBlock` -> `CheckInputScripts` at line `2680`, and mempool `PreChecks` / `CheckInputsFromMempoolAndCache` at lines `403, 1296`):
  - Precompute `const bool tx_is_drain_compliant` once per transaction (`tx.vout` has at least one Witness v2+ output and every non-`OP_RETURN` output satisfies `IsWitnessProgram(v, prog) && v >= 2`).
  - Pass `tx_is_drain_compliant` into `CScriptCheck`: if any input resolves to an `S1` suite (or `S2` CDR reveal) while `!tx_is_drain_compliant`, `CScriptCheck` fails immediately with `SCRIPT_ERR_INVALID_S1_DRAIN_OUTPUT` (`"bad-txns-s1-drain-output"`), keeping Bitcoin Core's multi-threaded `CCheckQueue<CScriptCheck>` completely lock-free.

### 5.5 Block-Level `VCU <= 80,000` Accounting

- In `Chainstate::ConnectBlock()` (`src/validation.cpp:2670`, beside `nSigOpsCost > MAX_BLOCK_SIGOPS_COST`), pass a `std::atomic<uint64_t>* block_vcu_acc` into every `CScriptCheck` (and synchronous script runs), summing `10 VCU` (`0xc0`/classical), `15 VCU` (`ML-DSA-44`), `25 VCU` (`ML-DSA-65`), calibrated `SLH-DSA-SHA2-128s` VCU, and any `S1` surcharges. After `control.Wait()` completes, reject blocks where `nBlockVcu.load() > 80'000` with `"bad-blk-vcu"`. Mirror the accumulator in `BlockAssembler::addPackageTxs()` (`src/node/miner.cpp`).

### 5.6 Linking Rust Static Library (`libbitagile_verify.a`) into CMake

- **Inquisition precedent**: Open [PR #115 (`BitcoinSimplicity`)](https://github.com/bitcoin-inquisition/bitcoin/pull/115) links a static C library into both `bitcoin_consensus` (`src/CMakeLists.txt:128`) and `bitcoinkernel` (`src/kernel/CMakeLists.txt:87`). No existing Inquisition PR invokes Cargo.
- **Build wiring (`cmake/bitagile_rust.cmake`)**: Use `add_custom_command` running `cargo build --release --locked --offline` on `crates/bitagile-ffi` (or consume `-DBITAGILE_PREBUILT_LIB=/path/to/libbitagile_verify.a` in deterministic CI) to expose an `IMPORTED STATIC` target `bitagile_verify` linked into `bitcoin_consensus` and `bitcoinkernel`.

## Q6. Upstream Merge Risks and Fallback ("BitAgile Signet")

### 6.1 Upstream Merge Plausibility

- **Part `(a)` (BIP-360 `P2MR`)**: **High plausibility** — assigned BIP number, published vectors in `bitcoin/bips`, ~230 lines of pure C++20 consensus/policy code, zero Rust dependencies, and zero opcode/leaf collisions.
- **Part `(b)` (BitAgile PQ leaves + Lifecycle + Rust FFI)**: **Low near-term upstream merge probability** on shared `bitcoin-inquisition/bitcoin` because it requires a Rust toolchain in CMake, collides on Tapleaf `0xc2` with BIP-441 PR #119 unless renumbered, and implements pre-BIP drafts.

### 6.2 Fallback Architecture and Cost: Public "BitAgile Signet"

Decouple `(a)` (submitted upstream to `bitcoin-inquisition/bitcoin`) from `(a) + (b)` (deployed on a dedicated public **BitAgile Signet** maintained in our Inquisition fork with prebuilt binaries):

| Component | Technical Setup | Estimated Monthly Cost |
| :--- | :--- | :--- |
| **Signet Challenge Key** | 1-of-2 `OP_CHECKMULTISIG` challenge script configured via `-signetchallenge`. `CSignetParams` (`src/kernel/chainparams.cpp:539-542`) hashes `signet_challenge` with `SHA256d` to derive a unique 4-byte P2P magic `pchMessageStart`, isolating the network from default Inquisition signet automatically. | **$0** |
| **Signer + Seed Nodes** | 1 block-signing node running Core's `contrib/signet/miner` (`bitcoin-util grind`, 10-min spacing) + 2 public P2P/RPC seed VPS nodes (`2 vCPU / 8 GB RAM / 80 GB NVMe`). | **$25 – $55 / month** |
| **Block Explorer** | Self-hosted `Esplora` / `mempool` indexer + UI (`4 vCPU / 8 GB RAM / 120 GB NVMe`) patched to display Witness v2 `tb1z...` addresses and active `S0/S1/S2` suite states. | **$20 – $40 / month** |
| **Faucet & Rehearsal Epochs** | Lightweight rate-limited web faucet colocated on the explorer VPS dispensing both `tb1z...` (3-leaf `P2MR`) and legacy `tb1q...`/`tb1p...` coins across scheduled `S0 -> S1 -> S2` demonstration epochs. | **$5 – $10 / month** |
| **Release Binaries** | GitHub Actions publishing signed tarballs (`linux-x86_64`, `linux-aarch64`, `macos-arm64`) and container images. | **$0** |
| **Total Operating Cost** | **Complete public BitAgile Signet (3 nodes + explorer + faucet + binaries)** | **~$50 – $105 / month** |
