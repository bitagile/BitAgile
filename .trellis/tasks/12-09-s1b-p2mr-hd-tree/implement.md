# Implementation Plan: Sprint 1B — `hd_derivation` & `p2mr_tree`

## Prerequisite Check

- Confirm `12-09-s1a-agile-primitives` is merged/completed and `cargo test -p agile-primitives` passes.

## Ordered Implementation Checklist

1. Add `crates/agile-p2mr-wallet` to workspace `Cargo.toml` with dependencies on `agile-primitives`, `bip39`, `bech32`, `hmac`, `sha2`, `subtle`, `zeroize`, and `thiserror`.
2. Implement `src/error.rs` (`AgileWalletError`) covering unhardened path rejection, orthogonality violations, malformed control blocks, and witness verification errors.
3. Implement `src/hd_derivation.rs` (`AgilePath`, hardened `HMAC-SHA512` traversal, `ZeroizeOnDrop` intermediate keys, and `derive_default_three_leaf_bundle`).
4. Implement `src/p2mr_tree.rs` (`P2mrTreeBuilder` with `>= 2` distinct `HardnessAssumption` validation, Huffman 3-leaf tree construction, Bech32m Witness v2 address encoder/decoder, `CompactControlBlock` serializer, and `verify_p2mr_spend`).
5. Add unit tests for 1,000-iteration determinism, unhardened rejection, orthogonality guard rejection, Bech32m round-trip (`bc1z` / `tb1z` / `bcrt1z`), and multi-leaf spend verification against a single Merkle root.

## Validation Commands

```bash
cargo fmt --all -- --check
cargo clippy -p agile-p2mr-wallet --all-targets -- -D warnings
cargo test -p agile-p2mr-wallet -- --nocapture
```
