# Design: Sprint 3′ — BIP-360 (`P2MR`) and BitAgile Deployments on Bitcoin Inquisition `29.x`

## 1. Scope & Architecture Overview

Sprint 3′ (`12-09-r3-inquisition-deployment`, Roadmap R1 Component C4) bridges the Sprint 1 Rust cryptographic core (`crates/agile-primitives` and `crates/agile-p2mr-wallet`) to Bitcoin Inquisition `29.x` (`v29.4-inq`, commit `3db09a1b5821b049af295091055c39e0f80846c7`) using the two-layer architecture specified in `research/inquisition/port-plan.md`:

1. **Part `(a)` — Pure C++20 Upstream-Ready BIP-360 v0.13.0 (`P2MR`) Heretical Deployment**:
   - Adds `src/binana/p2mr.json` (`BIN-2024-0360-000`, `DEPLOYMENT_P2MR`, `SCRIPT_VERIFY_P2MR`, `SCRIPT_VERIFY_DISCOURAGE_P2MR`) wired through Inquisition's 64-bit `src/binana.py` generator (`Signet period = 432`, `Regtest ALWAYS_ACTIVE period = 144`, `Mainnet NEVER_ACTIVE`).
   - Extends `PrecomputedTransactionData::Init()` to recognize 34-byte Witness v2 `OP_2 OP_PUSHBYTES_32 <32-byte Merkle root>` prevouts for BIP-341/342 SHA-256 sighash midstates, implements `VerifyWitnessProgram()` (`witversion == 2 && program.size() == 32 && !is_p2sh`) per BIP-360 **v0.13.0** (`bitcoin/bips@c1adae92e056679a24d0849d46a9909e5f3cbf93`, executing depth-0 `m = 0` leaf scripts normally at consensus), and updates `IsWitnessStandard()` in `src/policy/policy.cpp`.
   - Shipped as a clean, zero-Rust unified patch (`inquisition/patches/0001-bip360-p2mr-v0.13-heretical.patch`) ready for project-owner review prior to any upstream PR decision.

2. **Part `(b)` — `crates/bitagile-ffi` (`libbitagile_verify.a`) & BitAgile Consensus Layer**:
   - Exposes a panic-proof, integer-only `extern "C"` static library (`libbitagile_verify.a`) paired with `inquisition/include/bitagile_ffi.h` and `inquisition/cmake/bitagile_rust.cmake`.
   - **Single Cryptographic Implementation Rule**: `bitagile-ffi` contains **zero** independent cryptographic or Merkle codec re-implementations. Every hash, Merkle inclusion check, `pk_commitment`, signature verification, `S0/S1/S2` policy check, `S1` drain-only output check, and `VCU` calculation delegates directly to `agile-primitives` (`SchnorrSecp256k1Suite`, `MlDsa44Suite`, `SlhDsaSha2_128sSuite`) and `agile-p2mr-wallet` (`tapleaf_hash`, `tapbranch_hash`, `CompactControlBlock`, `TxOutputScript`, `SuiteHealthPolicy`, `verify_p2mr_spend`, `verify_agile_transaction`).
   - Layers `DEPLOYMENT_BITAGILE` (`BIN-2026-0361-000`, `inquisition/binana/bitagile.json` and `inquisition/patches/0002-bitagile-ffi-lifecycle-vcu.patch`) onto Part `(a)`, adding:
     - `OP_CHECKAGILESIG` (`0xba`) evaluation in BitAgile P2MR leaves with configurable leaf version profile: standalone default `(0xc2, 0xc4)` (`BITAGILE_LEAF_PROFILE_DEFAULT`) and collision-free `(0xc8, 0xca)` (`BITAGILE_LEAF_PROFILE_BIP441_COMPAT`) for co-deployment alongside BIP-440/441 Tapleaf `0xc2`.
     - Per-item witness stack ceiling lifted to `16,384` bytes (`MAX_WITNESS_ELEMENT_BYTES`) strictly inside active BitAgile PQC leaves while keeping `80` / `520` bytes for `0xc0` tapscript.
     - Deployment-controlled `S0` (`ActiveS0`), `S1` (`IsolatedS1`), and `S2` (`DisabledS2`) suite lifecycle states.
     - Transaction-level **`S1` Drain-Only Output Rule**: any transaction spending one or more `S1` inputs MUST send all non-`OP_RETURN` value exclusively to Witness v2 `P2MR` (`0x52 0x20 <32-byte root>`) outputs with at least one `P2MR` destination, rejecting `P2PK`, `P2PKH`, `P2SH`, `P2WPKH`, `P2WSH`, `P2TR`, or `OP_RETURN`-only transactions with `BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT` (`InvalidS1DrainOutput`).
     - Block-level **`80,000 VCU`** ceiling (`MAX_BLOCK_VCU = 80,000`, `10 VCU` `0xc0`, `15 VCU` `0xc2` ML-DSA-44, `60 VCU` `0xc4` SLH-DSA-SHA2-128s, plus optional `S1` VCU surcharge).

## 2. Spec 04 §3.2 C-FFI Consensus Safety Contract

Every `#[no_mangle] pub extern "C"` symbol in `crates/bitagile-ffi/src/lib.rs` enforces all six rules of Spec 04 §3.2:

1. **Mandatory `std::panic::catch_unwind` Returning `-1`**:
   - Every exported C entry point wraps its entire body in `std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ...))`. Any unexpected panic returns `BITAGILE_ERR_PANIC = -1` (`0` for `bitagile_abi_version`) and never unwinds across `extern "C"`.
   - Verified explicitly across the C++ ABI boundary under ASan+UBSan via `bitagile_ffi_self_test_catch_unwind(1)`.
2. **Bounds Validation Before Slice Construction (No Untrusted Preallocation)**:
   - Every `(ptr, len)` input checks `!ptr.is_null()` (even when `len == 0` unless explicitly documented optional) and `len <= BITAGILE_FFI_MAX_SLICE_BYTES` (`65,536` bytes), plus `inputs_len <= 4,096`, `outputs_len <= 4,096`, `witness_len <= 16`, and per-element `len <= 16,384` for witness items, before calling `std::slice::from_raw_parts` or allocating any `Vec`.
3. **Constant-Time Comparisons (`subtle::ConstantTimeEq`)**:
   - Both `P2MR` Merkle root reconstruction (`bitagile_verify_p2mr_root`, `CompactControlBlock::verify_inclusion`) and `32`-byte `pk_commitment` verification (`bitagile_verify_op_checkagilesig`, `verify_p2mr_spend`) use `subtle::ConstantTimeEq`.
4. **Platform-Independent Integer-Only Verification**:
   - `#![deny(clippy::float_arithmetic, clippy::unwrap_used, clippy::expect_used, unsafe_op_in_unsafe_fn)]` at crate root; deterministic error codes and identical `VCU` outputs across `aarch64` and `x86_64`.
5. **Deterministic Error Precedence & Orthogonality**:
   - Structural bounds and `S2` / `S1` circuit-breaker rules execute *before* Merkle hashing and signature verification:
     `Null/Bounds (-2) -> ControlBlock (-3) -> SuiteDisabled S2 (-6) -> InvalidS1DrainOutput (-7) -> MerkleRootMismatch (-4) -> VcuBudgetExceeded (-10) -> PkCommitmentMismatch (-8) -> SigVerificationFailed (-9)`.
   - `0xc6` (`LEAF_VERSION_RESERVED_STARK`) is unconditionally rejected per ADR 0001.
6. **Reproducible Static Archive**:
   - Built offline against committed workspace `Cargo.lock` into `libbitagile_verify.a`, with SHA-256 recorded in verification artifacts and `handoff.md`.

## 3. Resolution of BIP-360 v0.13.0 Depth-0 (`m = 0`) vs BitAgile `m >= 1` Policy

Following Sprint 1D's upstream finding (`bitcoin/bips@c1adae92`, BIP-360 v0.13.0):
- **Plain BIP-360 consensus (`allow_depth_zero = 1`)**: `bitagile_verify_p2mr_root` and `0001-bip360-p2mr-v0.13-heretical.patch` allow `0 <= m <= 128` (`1 <= control.size() <= 4097`, `(control.size() - 1) % 32 == 0`, `(control[0] & 1) == 1`) and execute the leaf script normally under `SigVersion::TAPSCRIPT`. Thus signed depth-0 `0xc0` spends pass while unsigned depth-0 `OP_CHECKSIG` (`p2mr_spend_depth_zero_missing_signature`) fails script execution.
- **BitAgile PQC leaves (`0xc2`/`0xc4` or `0xc8`/`0xca`)**: Require `1 <= m <= 128` (`allow_depth_zero = 0`), preserving Spec 01 §1.2 multi-leaf orthogonality.

## 4. C ABI Surface (`inquisition/include/bitagile_ffi.h`)

| Function | Purpose |
| :--- | :--- |
| `bitagile_abi_version()` | Returns `BITAGILE_ABI_VERSION` (`1`). |
| `bitagile_compute_tapleaf_hash(...)` | Exposes `agile_p2mr_wallet::tapleaf_hash` (`TaggedHash("TapLeaf", ...)`). |
| `bitagile_compute_tapbranch_hash(...)` | Exposes `agile_p2mr_wallet::tapbranch_hash` (lexicographically sorted `TapBranch`). |
| `bitagile_verify_p2mr_root(...)` | Validates BIP-360 control block (`0 <= m <= 128` or `1 <= m <= 128`) and checks constant-time Merkle root equality. |
| `bitagile_verify_schnorr_tapscript(...)` | Verifies BIP-340/342 64B/65B Schnorr signatures via `SchnorrSecp256k1Suite` with `S0/S1/S2` gating and `VCU` accounting. |
| `bitagile_verify_op_checkagilesig(...)` | Verifies `0xc2`/`0xc4` (or `0xc8`/`0xca`) `OP_CHECKAGILESIG` leaves via `MlDsa44Suite` / `SlhDsaSha2_128sSuite` with constant-time `pk_commitment` and `S0/S1/S2` gating. |
| `bitagile_verify_p2mr_witness(...)` | Single-input Witness v2 `P2MR` verifier wrapping `agile_p2mr_wallet::verify_p2mr_spend` + `BitAgilePolicyConfig`. |
| `bitagile_check_s1_drain_outputs(...)` | Enforces the Witness v2 `P2MR` + optional `OP_RETURN` `S1` Drain-Only Output Rule across transaction outputs. |
| `bitagile_verify_transaction(...)` | Full multi-input transaction & block-budget (`<= 80,000 VCU`) verifier wrapping `agile_p2mr_wallet::verify_agile_transaction`. |
| `bitagile_ffi_self_test_catch_unwind(...)` | Triggers an intentional internal panic when `trigger_panic != 0` to prove `catch_unwind` returns `-1` under ASan/UBSan. |

## 5. Verification & Sanitizer Gate

Because upstream PR submission on `bitcoin-inquisition/bitcoin` is strictly reserved for the project owner, Sprint 3′ validates both layers end-to-end offline:
1. **Rust Workspace Gate**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace --offline` (including `crates/bitagile-ffi/tests/ffi_tests.rs`).
2. **Inquisition Patch & BINANA Codegen Gate**: Verify `inquisition/patches/0001-bip360-p2mr-v0.13-heretical.patch` and `0002-bitagile-ffi-lifecycle-vcu.patch` apply cleanly (`git apply --check`) against Bitcoin Inquisition `29.x` (`3db09a1`) and `src/binana.py` generates valid `binana.h` + `deployments.json` for `DEPLOYMENT_P2MR` and `DEPLOYMENT_BITAGILE`.
3. **C++20 AddressSanitizer + UndefinedBehaviorSanitizer Consensus Gate** (`inquisition/scripts/verify_asan_ubsan.sh`): Compiles `inquisition/tests/inquisition_consensus_asan_test.cpp` with `clang++ -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror` linked directly against `libbitagile_verify.a`, executing:
   - All `38` official BIP-360 v0.13.0 vectors (`tests/vectors/bip360/{p2mr_construction.json, p2mr_pqc_construction.json, p2mr_spending.json}`) across the C++ FFI boundary;
   - Cross-language golden vectors from `tests/vectors/sprint1_p2mr_vectors.json`;
   - Simulated Signet block/mempool consensus checks proving an `S1` input paying `P2WPKH`, `P2TR`, or `OP_RETURN`-only is rejected (`BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT`) while an `S1` drain into Witness v2 `P2MR` is mined;
   - 4-epoch `S0 -> S1 -> S2` crisis failover (`0xc0 -> 0xc2 -> 0xc4`), `(0xc8, 0xca)` BIP-441 collision-free leaf profile, `80,000 VCU` block cap (`bad-blk-vcu`), null/oversized pointer defenses, and `catch_unwind` `-1` panic containment with **zero** ASan/UBSan warnings or memory leaks.
