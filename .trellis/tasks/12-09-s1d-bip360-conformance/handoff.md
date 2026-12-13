# Handoff: Sprint 1D — BIP-360 Conformance Vectors & Plain-BIP-360 Profile

## 1. Summary

Completed `12-09-s1d-bip360-conformance` (Adoption Component C1 in `docs/roadmap.md` §2):

1. **Vendored official upstream BIP-360 test vectors** from `bitcoin/bips` at pinned commit `c1adae92e056679a24d0849d46a9909e5f3cbf93` (`bip-0360/ref-impl/common/tests/data/{p2mr_construction.json, p2mr_pqc_construction.json, p2mr_spending.json}`) into `tests/vectors/bip360/` with `SOURCE.md`.
2. **Proved 100% byte-for-byte BIP-360 conformance** in `crates/agile-p2mr-wallet/tests/bip360_vectors.rs` across all 15 construction vectors (8 in `p2mr_construction.json`, 7 in `p2mr_pqc_construction.json`), all 12 valid script-path spends (including depth-1, depth-2, maximum depth `m = 128` 4,097-byte control block, BIP-342 `SIGHASH` flags, annex, and unknown leaf version `0xfa`), and all 11 invalid spend vectors in `p2mr_spending.json` — with **zero** hashing or codec mismatches in `p2mr_tree.rs`.
3. **Added `P2mrProfile { BitAgile, Bip360Plain }`** (`src/profile.rs` + `src/p2mr_tree.rs`), allowing external wallets to use `agile-p2mr-wallet` for pure `0xc0` BIP-360 tapscript trees without BitAgile's multi-assumption orthogonality requirement while keeping `BitAgile` as the default profile and enforcing `m >= 1` and pre-activation mainnet safety warnings across both profiles.

## 2. Deliverables & Paths

Strictly restricted to the task's allowed paths:

- `crates/agile-p2mr-wallet/src/profile.rs` — `P2mrProfile` enum (`BitAgile` default, `Bip360Plain` explicit `0xc0`-only profile) with mainnet pre-activation safety documentation.
- `crates/agile-p2mr-wallet/src/p2mr_tree.rs` — threaded `P2mrProfile` into `P2mrTreeBuilder` (`P2mrTreeBuilder::with_profile`, `P2mrTreeBuilder::build_explicit_tree`, `P2mrTreeNode`, `AgileLeaf::new_tapscript_0xc0`, `P2mrTree::profile`) and added mainnet pre-activation doc warnings without breaking any Sprint 1B/1C API.
- `crates/agile-p2mr-wallet/tests/bip360_vectors.rs` — data-driven conformance tests covering all 38 test cases across `p2mr_construction.json`, `p2mr_pqc_construction.json`, and `p2mr_spending.json`, plus `P2mrProfile` acceptance tests.
- `tests/vectors/bip360/SOURCE.md` — upstream `bitcoin/bips` commit hash, canonical URLs, license, and extraction notes.
- `tests/vectors/bip360/p2mr_construction.json` — vendored upstream construction vectors.
- `tests/vectors/bip360/p2mr_pqc_construction.json` — vendored upstream PQC construction vectors.
- `tests/vectors/bip360/p2mr_spending.json` — vendored upstream valid and invalid spend vectors.
- `.trellis/tasks/12-09-s1d-bip360-conformance/handoff.md` — this handoff document.

## 3. Verification Commands & Outputs

All required validation commands executed on Apple M4 Pro (`rustc 1.95.0` / `cargo 1.95.0`):

- `cargo fmt --all -- --check`: **exit code 0**
- `cargo clippy --workspace --all-targets -- -D warnings`: **exit code 0** (0 warnings, 0 errors)
- `cargo test -p agile-p2mr-wallet --test bip360_vectors -- --nocapture`: **exit code 0** (`3 passed; 0 failed` in `0.08s`, verifying all 15 construction vectors, 12 valid spend vectors, 11 invalid spend vectors, and 6 profile acceptance checks)
- `cargo test --workspace`: **exit code 0** (`17 passed; 0 failed` across `agile-primitives` and `agile-p2mr-wallet`, including all Sprint 1A, Sprint 1B, Sprint 1C, and Sprint 1D tests)
- `git status --short`: **exit code 0** (only allowed paths staged/committed; unrelated pre-existing `.trellis/tasks/12-09-p1b-zkvm-seed-lifting-bench/task.json` left unstaged)

## 4. Key Design Decisions

- **Allowed-paths hygiene via `#[path = "profile.rs"] pub mod profile;`**: Exposed `P2mrProfile` from `src/profile.rs` through `pub mod p2mr_tree` (`agile_p2mr_wallet::p2mr_tree::P2mrProfile` and `agile_p2mr_wallet::p2mr_tree::profile::P2mrProfile`) without modifying `src/lib.rs`, `src/error.rs`, or `Cargo.toml`.
- **Explicit binary tree compilation (`P2mrTreeNode` + `build_explicit_tree`)**: Added alongside `P2mrTreeBuilder`'s Huffman builder so caller-specified `0xc0` tapscript trees (including Lightning contracts, asymmetric 3-leaf trees, duplicate-leaf trees, and depth-128 trees) compile directly under `P2mrProfile::Bip360Plain` and reproduce BIP-360's control blocks in exact leaf declaration order.
- **Iterative 512-level JSON parser in `tests/bip360_vectors.rs`**: Upstream `p2mr_spending.json` embeds a depth-128 nested JSON array (`135` total JSON nesting levels), which exceeds `serde_json`'s default 128-level recursion limit unless `serde_json/unbounded_depth` is enabled in `Cargo.toml`. Parsing `p2mr_spending.json` iteratively in the test harness avoided modifying `Cargo.toml` while keeping a strict 512-level DoS cap.

## 5. Spec Finding / Upstream BIP-360 Conflict Report (Important for Spec 01)

Per `implement.md` rule 3 (*"Any conflict between the specs and BIP-360 must be reported in the handoff, not fixed silently"*):

- **Finding**: Upstream `bitcoin/bips` updated `bip-0360.mediawiki` from **v0.12.1** to **v0.13.0** (dated `2026-12-04`, merged `2026-12-09` in `bitcoin/bips` PR #2388 at commit `c1adae92e056679a24d0849d46a9909e5f3cbf93`: *"Revert depth-zero auto-success"* / *"Execute depth-zero leaf scripts; policy may discourage such paths"*).
  - Under BIP-360 v0.12.0–v0.12.1 (cited in BitAgile Spec 01 §1.2 and `external-facts.md`), a depth-0 (`m = 0`, single-leaf, 1-byte control block `0xc1`) `P2MR` tree skipped script execution and succeeded unconditionally (anyone-can-spend).
  - Under BIP-360 **v0.13.0** (`c1adae92`), consensus **executes** depth-zero leaf scripts normally (`p2mr_spending.json` group 0 `txinIndex 3` is a valid signed depth-0 `OP_CHECKSIG` spend, and `p2mr_spend_depth_zero_missing_signature` fails without a signature). However, BIP-360 v0.13.0 Rationale §2 still explicitly states: *"Wallet policy may still discourage their creation, and relay policy may discourage their spends, without changing consensus validity."*
- **Action Taken (No Silent Spec Change)**:
  - Kept `m >= 1` strictly enforced in `P2mrTreeBuilder` (under both `P2mrProfile::BitAgile` and `P2mrProfile::Bip360Plain`) and `CompactControlBlock::from_bytes`, obeying Spec 01 §1.2 and `s1d/prd.md` R3 verbatim.
  - Recommended follow-up for Spec 01 §1.2 & Sprint 3′ consensus FFI: update Spec 01 §1.2's background note on BIP-360 depth-0 semantics from v0.12.1 ("anyone-can-spend") to v0.13.0 ("consensus executes the script, while wallet/relay policy discourages `m = 0`; BitAgile wallets still require `m >= 1`"). In Sprint 3′ (`bitagile-ffi` / Bitcoin Inquisition consensus patch), decide whether consensus validation for `0xc0` under plain BIP-360 allows `m = 0` per BIP-360 v0.13.0 while `0xc2`/`0xc4` or wallet policy continues to require `m >= 1`.

## 6. Review Notes

- Branch: `feat/s1d-bip360-conformance` (stacked on `feat/s1c-counter-wal-failover-router` at `19ea4d6`).
- Only the 5 allowed paths in `prd.md` are modified/added.
- Do not merge prematurely before upstream stacked PRs (#25, #26, #27) are reviewed.

## 7. Next Steps

- Sprint 1 (`s1a`, `s1b`, `s1c`, `s1d`) and Track M (`rm`) are all implemented, verified, and opened for review.
- Next parallelizable tracks per `docs/roadmap.md`:
  - **Track L (`12-09-rl-lifecycle-bip-draft`)**: standalone Suite Lifecycle (`S0/S1/S2`) BIP draft.
  - **Track R3 (`12-09-r3-inquisition-research` / `12-09-r3-inquisition-deployment`)**: Bitcoin Inquisition signet research & `bitagile-ffi` integration.
  - **Track D (`12-09-rd1-exposure-dataset-pipeline`)**: mainnet quantum exposure dataset pipeline.
