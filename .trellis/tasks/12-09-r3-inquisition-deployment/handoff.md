# Handoff: Sprint 3′ — BIP-360 (`P2MR`) and BitAgile Deployments on Bitcoin Inquisition `29.x`

## 1. Summary

Completed `12-09-r3-inquisition-deployment` (Roadmap R1 Sprint 3′ / Component C4), delivering both the upstream-ready BIP-360 (`P2MR` v0.13.0) Heretical Deployment patch and the stacked BitAgile C-FFI consensus layer on Bitcoin Inquisition `29.x` (`v29.4-inq`, base commit `3db09a1b5821b049af295091055c39e0f80846c7`):

1. **Part `(a)` — Pure C++20 BIP-360 v0.13.0 (`P2MR`) Heretical Deployment (`inquisition/patches/0001-bip360-p2mr-v0.13-heretical.patch`)**:
   - Registers `DEPLOYMENT_P2MR` (`BIN-2024-0360-000`, `SCRIPT_VERIFY_P2MR`, `SCRIPT_VERIFY_DISCOURAGE_P2MR`) via `src/binana/p2mr.json` and `src/binana.py` (`Signet period = 432`, `Regtest ALWAYS_ACTIVE period = 144`, `Mainnet NEVER_ACTIVE`).
   - Updates `PrecomputedTransactionData::Init()` to initialize BIP-341/342 SHA-256 sighash midstates for 34-byte Witness v2 (`OP_2 OP_PUSHBYTES_32 <32-byte Merkle root>`) prevouts, implements `ComputeP2MRMerkleRoot()` and `VerifyWitnessProgram()` (`witversion == 2 && program.size() == 32 && !is_p2sh`) executing leaf scripts at all valid depths `0 <= m <= 128` per BIP-360 v0.13.0 (`bitcoin/bips@c1adae92e056679a24d0849d46a9909e5f3cbf93`), and adds Witness v2 standardness checks in `IsWitnessStandard()`.
   - Zero Rust or BitAgile coupling. **Per project policy, no upstream PR was opened on `bitcoin-inquisition/bitcoin`**; the patch is ready for project-owner review.
2. **Part `(b)` — `crates/bitagile-ffi` (`libbitagile_verify.a`), `OP_CHECKAGILESIG`, `S0/S1/S2` Lifecycle, `S1` Drain-Only Rule & `80,000 VCU` Cap**:
   - Built `crates/bitagile-ffi` (`[lib] name = "bitagile_verify"`, `crate-type = ["staticlib", "rlib"]`) paired with `inquisition/include/{bitagile_ffi.h, bitagile_consensus.h}`, `inquisition/cmake/bitagile_rust.cmake`, `inquisition/binana/bitagile.json` (`BIN-2026-0361-000`), and `inquisition/patches/0002-bitagile-ffi-lifecycle-vcu.patch`.
   - **Zero second cryptographic implementation**: delegates 100% of `TapLeaf` / `TapBranch` hashing, `CompactControlBlock` Merkle root verification, `pk_commitment` checks, BIP-340 `Schnorr`, FIPS 204 `ML-DSA-44`, FIPS 205 `SLH-DSA-SHA2-128s`, `S0/S1/S2` gating, and `S1` output script classification directly to Sprint 1 crates `crates/agile-primitives` and `crates/agile-p2mr-wallet`.
   - Verified 100% clean across the C++20 `extern "C"` boundary under **AddressSanitizer and UndefinedBehaviorSanitizer** (`clang++ -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror`) across all `39/39` official BIP-360 v0.13.0 vectors, Sprint 1 cross-language golden vectors, Signet `S1` Drain-Only block/transaction enforcement (`InvalidS1DrainOutput`), 4-epoch `S0 -> S1 -> S2` crisis failover (`0xc0 -> 0xc2 -> 0xc4`), collision-free `(0xc8, 0xca)` BIP-441 leaf profile, `80,000 VCU` block ceiling (`bad-blk-vcu`), and `std::panic::catch_unwind` returning `-1`.

## 2. Deliverables & Paths

Strictly restricted to allowed paths on branch `feat/r3-inquisition-deployment` (stacked on `feat/s1d-bip360-conformance` `dae69f3`):

- `Cargo.toml`, `Cargo.lock` — added `"crates/bitagile-ffi"` to workspace members and aligned `tracing-attributes = 0.1.31` for reproducible offline builds.
- `crates/bitagile-ffi/Cargo.toml` — `[lib] name = "bitagile_verify"`, `crate-type = ["staticlib", "rlib"]`.
- `crates/bitagile-ffi/src/lib.rs` — panic-proof `extern "C"` consensus verifier enforcing all 6 rules of Spec 04 §3.2.
- `crates/bitagile-ffi/tests/ffi_tests.rs` — Rust FFI unit & integration tests (5 test functions covering ABI version, `catch_unwind == -1`, null/bounds checks, depth-0 vs `m >= 1` rules, 4-epoch failover, `S1` drain-only rule, `VCU` ceiling, and `(0xc8, 0xca)` BIP-441 compatibility profile).
- `crates/bitagile-ffi/examples/export_signet_drill_vectors.rs` — deterministic FIPS 204 / FIPS 205 / BIP-340 signed spend fixture exporter for C++20 sanitizer consensus drills.
- `inquisition/README.md` — architecture, directory layout, patch-application guide, and sanitizer verification instructions.
- `inquisition/binana/{p2mr.json, bitagile.json}` — Heretical Deployment definitions for `DEPLOYMENT_P2MR` (`BIN-2024-0360-000`) and `DEPLOYMENT_BITAGILE` (`BIN-2026-0361-000`).
- `inquisition/cmake/bitagile_rust.cmake` — CMake integration module linking `libbitagile_verify.a` into `bitcoin_consensus`.
- `inquisition/include/{bitagile_ffi.h, bitagile_consensus.h}` — C ABI declarations and C++20 Witness v2 / `S1` Drain / `80,000 VCU` consensus evaluator.
- `inquisition/patches/{0001-bip360-p2mr-v0.13-heretical.patch, 0002-bitagile-ffi-lifecycle-vcu.patch}` — clean DCO-signed unified patches verified against Bitcoin Inquisition `29.x` (`3db09a1`).
- `inquisition/tests/inquisition_consensus_asan_test.cpp` & `inquisition/scripts/verify_asan_ubsan.sh` — automated C++20 AddressSanitizer + UndefinedBehaviorSanitizer + Inquisition patch + BINANA codegen verification harness.
- `.trellis/tasks/12-09-r3-inquisition-deployment/{design.md, implement.md, handoff.md}` — finalized task design, implementation plan, and handoff report.

## 3. Verification Commands, Artifact Hashes & Outputs

Executed on Apple Silicon (`aarch64-apple-darwin`, `rustc 1.95.0`, `cargo 1.95.0`, Apple `clang++` C++20 with `-fsanitize=address,undefined`):

- `cargo fmt --all -- --check`: **exit code 0** (0 formatting diffs)
- `cargo clippy --workspace --all-targets --offline -- -D warnings`: **exit code 0** (0 warnings, 0 errors across `agile-primitives`, `agile-p2mr-wallet`, and `bitagile-ffi`)
- `cargo test --workspace --offline`: **exit code 0** (`22 passed; 0 failed` across all workspace test targets, including 1,000-iteration deterministic derivation, WAL counter rollback fallback, `39/39` BIP-360 vectors, and 5 `bitagile-ffi` test suites)
- **Reproducible `libbitagile_verify.a` SHA-256** (Spec 04 §3.2 rule 6):
  - Default release build (`cargo build --release --locked --offline -p bitagile-ffi`): `60257a59ea2725e081953625a7b3ecd0f2618dabb95fdb77e1587cfab3dfefe6` (verified bit-for-bit identical across two independent `CARGO_TARGET_DIR` builds)
  - Explicit `MACOSX_DEPLOYMENT_TARGET`-pinned ASan harness link build: `8507d46666694678d241aca817c41f5bc6c518785e96a432256b222499ee7a08`
- `bash inquisition/scripts/verify_asan_ubsan.sh`: **exit code 0** (0 compiler warnings, 0 linker warnings, 0 ASan/UBSan findings):
  - `[3/4]` Clean `git apply --check` & `git apply` of `0001-bip360-p2mr-v0.13-heretical.patch` and `0002-bitagile-ffi-lifecycle-vcu.patch` onto Bitcoin Inquisition `29.x` (`3db09a1`) + `src/binana.py` code generation of `DEPLOYMENT_P2MR` and `DEPLOYMENT_BITAGILE`: **PASS**
  - `[Suite 1]` Spec 04 §3.2 ABI v1, `bitagile_ffi_self_test_catch_unwind(1) == -1`, null/alignment/`65,536`-byte & `16,384`-byte bounds checks under ASan+UBSan: **PASS**
  - `[Suite 2]` Official upstream BIP-360 v0.13.0 vectors (`16/16` construction across `p2mr_construction.json` + `p2mr_pqc_construction.json`, `12/12` valid spends including depth-0 `0xc1` and depth-128 `4,097`-byte control block, `11/11` invalid spends including `p2mr_spend_depth_zero_missing_signature` = `39/39`): **PASS**
  - `[Suite 3]` Sprint 1 cross-language golden vectors (`tests/vectors/sprint1_p2mr_vectors.json` `0xc0`, `0xc2`, `0xc4` leaf hashes, control blocks, and `bcrt1z` address): **PASS**
  - `[Suite 4]` Signet `S1` Drain-Only consensus rule (`S1` -> `P2WPKH`/`P2TR`/`OP_RETURN`-only rejected with `InvalidS1DrainOutput` / `BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT = -7`; `S1` -> Witness v2 `P2MR` + `OP_RETURN` mined), 4-epoch `S0 -> S1 -> S2` crisis failover (`0xc0 -> 0xc2 -> 0xc4`), 1-bit SLH-DSA signature tamper rejection, and `(0xc8, 0xca)` BIP-441 collision-free leaf profile: **PASS**
  - `[Suite 5]` Block-level `80,000 VCU` ceiling (`80,000 VCU` block accepted; `80,010 VCU` block rejected with `bad-blk-vcu` / `BITAGILE_ERR_VCU_BUDGET_EXCEEDED = -10`): **PASS**

## 4. Key Engineering & Consensus Decisions

1. **Opcode `0xba` Domain Separation Between `0xc0` Tapscript and BitAgile PQC Leaves**:
   - In BIP-342 `0xc0` Tapscript, `0xba` is `OP_CHECKSIGADD`. Rather than registering `0xba` in `inquisition/binana/bitagile.json` (which would inject `0xba` into `INQ_SUCCESS_OPCODES` and shadow `OP_CHECKSIGADD` inside `0xc0` Tapscript), `0002-bitagile-ffi-lifecycle-vcu.patch` leaves `0xc0` Tapscript's `OP_CHECKSIGADD` untouched and evaluates the fixed 36-byte `0x01 <alg_tag> 0x20 <32-byte pk_commitment> 0xba` (`OP_CHECKAGILESIG`) template strictly inside active BitAgile PQC leaf versions (`(0xc2, 0xc4)` or `(0xc8, 0xca)`).
2. **Co-Deployment Isolation Against Inquisition PR #119 (`BIP-440/441` Tapleaf `0xc2`)**:
   - `BitAgilePolicyConfig::leaf_profile` isolates leaf version assignments between `BITAGILE_LEAF_PROFILE_DEFAULT` (`0xc2` lattice, `0xc4` hash) for standalone BitAgile Signet and `BITAGILE_LEAF_PROFILE_BIP441_COMPAT` (`0xc8` lattice, `0xca` hash) for co-deployment alongside BIP-440/441 Script Restoration.
3. **BIP-360 v0.13.0 Depth-0 (`m = 0`) vs BitAgile `m >= 1` Orthogonality**:
   - Plain BIP-360 consensus (`allow_depth_zero = 1`) permits `0 <= m <= 128` and executes depth-0 `0xc0` scripts normally, whereas BitAgile PQC leaves (`0xc2`/`0xc4` and `0xc8`/`0xca`) enforce `m >= 1` (`control.size() >= 33`) at consensus and standardness.

## 5. Acceptance Criteria Checklist (`prd.md`)

- [x] **(a)** BIP-360 (`P2MR` v0.13.0) ported cleanly to Bitcoin Inquisition `29.x` (`0001-bip360-p2mr-v0.13-heretical.patch` + `binana.py` verified); all `39/39` official BIP-360 test vectors pass; upstream-ready patch prepared for owner review without opening an upstream PR.
- [x] **(b)** On Signet consensus evaluation, a transaction spending an `S1` input to a non-`P2MR` output (`P2WPKH`, `P2TR`, or `OP_RETURN`-only) is rejected with `InvalidS1DrainOutput`, while a drain into Witness v2 `P2MR` is accepted and mined.
- [x] **(b)** Consensus rules call the Sprint 1 C1 crates (`agile-primitives` and `agile-p2mr-wallet`) directly through `crates/bitagile-ffi` (`libbitagile_verify.a`) with **zero** second cryptographic implementation.
- [x] **(b)** FFI boundary verified clean under **AddressSanitizer and UndefinedBehaviorSanitizer** (`0` warnings, `0` leaks, `catch_unwind` returning `-1` verified across C++20 `extern "C"`).

## 6. Review Notes

- Branch: `feat/r3-inquisition-deployment` (stacked on `feat/s1d-bip360-conformance` `dae69f3` / PR #28).
- Pre-existing untracked directories from sibling branches (`data/`, `tools/`, `site/`), `.DS_Store`, `target/`, and pre-existing modified `.trellis/tasks/12-09-p1b-zkvm-seed-lifting-bench/task.json` were strictly excluded from staging.

## 7. Next Steps

- Review stacked PRs (#25 -> #26 -> #27 -> #28 -> Sprint 3′ PR) and decide whether/when the project owner wishes to submit `inquisition/patches/0001-bip360-p2mr-v0.13-heretical.patch` upstream to `bitcoin-inquisition/bitcoin`.
- Proceed to **Sprint 4′** public BitAgile Signet live 3-break chaos rehearsal (`sim_algo_compromise.py` against a live public Signet node running `0001 + 0002`) once PR review completes.
