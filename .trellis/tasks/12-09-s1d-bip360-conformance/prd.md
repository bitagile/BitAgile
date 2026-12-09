# s1d: BIP-360 conformance vectors and a plain-BIP-360 profile

## Goal

Make component C1 (`docs/roadmap.md` §2) useful to wallets even if the BitAgile extensions are never activated:
1. Prove that `crates/agile-p2mr-wallet` is byte-compatible with BIP-360 by passing BIP-360's own test vectors.
2. Add a **plain-BIP-360 profile**: trees with only `0xc0` (tapscript) leaves, and no BitAgile orthogonality requirement. Wallets could then adopt the crate for BIP-360 alone.

## Read first

- The `docs/specs/01-bip-agile-p2mr-and-hd-wallet.md` §1–§2 (v0.2.0).
- `.trellis/tasks/12-09-p0-english-specs-corrections/research/external-facts.md`, the BIP-360 section (the exact hashing and control-block rules).
- The `s1b` PRD and design, plus the code it produced.

## Dependencies

Start only after `12-09-s1b-p2mr-hd-tree` has `review.md` = PASS. This task can run in parallel with `s1c` because their files don't overlap (see the allowed paths).

## Allowed paths

- `crates/agile-p2mr-wallet/src/p2mr_tree.rs`, but only to add the profile parameter
- `crates/agile-p2mr-wallet/src/profile.rs` (new)
- `crates/agile-p2mr-wallet/tests/bip360_vectors.rs` (new)
- `tests/vectors/bip360/` (new), for vendored copies of the BIP-360 vectors with a source note
- `.trellis/tasks/12-09-s1d-bip360-conformance/handoff.md`

## Requirements

- **R1 Vendored vectors**
  - Find the test vectors in the bitcoin/bips repo for BIP-360 (the `bip-0360/` assets directory, or vectors in the BIP text) at a pinned commit.
  - Vendor them into `tests/vectors/bip360/` with a `SOURCE.md` that gives the commit hash and URL.
  - If BIP-360 publishes no machine-readable vectors, extract the examples from the BIP text by hand, and write that down in `SOURCE.md`.
- **R2 Conformance tests**
  - For every vector: scriptPubKey construction, leaf hashes, branch hashes, Merkle root, control block encode/decode, and the address string must match byte for byte.
  - Invalid vectors, if any, must be rejected.
- **R3 Profiles**
  - Add an `enum P2mrProfile { BitAgile, Bip360Plain }`.
  - Under `BitAgile`, keep all of the existing rules: at least two orthogonal assumptions, BitAgile leaf versions allowed, m ≥ 1.
  - Under `Bip360Plain`, allow only leaf version `0xc0` and skip the orthogonality check. m ≥ 1 is still required: BitAgile policy refuses depth-0 trees, because BIP-360 treats a depth-0 tree as anyone-can-spend.
  - The default is `BitAgile`. Selecting the profile must be explicit at the API level, and must not be a feature flag.
- **R4 Safety**
  - Under `Bip360Plain`, the builder must refuse any non-`0xc0` leaf with a typed error.
  - Document on the public API that P2MR outputs must not be created on mainnet before BIP-360 activates (Spec 01 §1).
- **R5 No regressions**: s1b's tests must still pass unchanged.

## Acceptance Criteria

- [ ] `cargo test -p agile-p2mr-wallet --test bip360_vectors` passes, covering every vendored vector.
- [ ] Profile tests pass:
  - a `Bip360Plain` tree with 0xc0-only leaves builds;
  - a `Bip360Plain` tree with a 0xc2 leaf is rejected;
  - a `BitAgile` tree with 0xc0-only leaves is rejected with `InsufficientOrthogonality`.
- [ ] `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` pass.
- [ ] `SOURCE.md` pins the vector source.
- [ ] `handoff.md` contains all 7 sections.

## Out of Scope

- Signing and verification for BitAgile suites (s1a), routing (s1c), and consensus code (Sprint 3′).
