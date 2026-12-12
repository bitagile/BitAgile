# Handoff: Sprint 1B — `BIP-AgileHD` All-Hardened Derivation & Witness v2 `P2MR` Merkle Codec

## 1. Summary

Implemented `crates/agile-p2mr-wallet` (`hd_derivation.rs`, `p2mr_tree.rs`, `error.rs`) on top of `agile-primitives` (Sprint 1A), delivering:

- **All-hardened `BIP-AgileHD` key tree (`hd_derivation.rs`)**: standard BIP-32 `CKDpriv` (`HMAC-SHA512("Bitcoin seed", S)` and `(parse256(I_L) + k_par) mod n` via `secp256k1` scalar tweak arithmetic) traversing `m / 360' / coin_type' / account' / suite_family' / role' / address_index'`, plus BIP-39 `PBKDF2-HMAC-SHA512` (2,048 rounds) mnemonic-to-seed expansion. Strict rejection of any unhardened path index (`< 0x8000_0000`) and reserved v1 `suite_family' = 3'` (ADR 0001).
- **Witness v2 `P2MR` Merkle tree builder, Bech32m address codec & spend verifier (`p2mr_tree.rs`)**: BIP-360 `TapLeaf` / sorted `TapBranch` hashing, Huffman tree construction (`0xc0` depth 1 / `33 B` control block; `0xc2` ML-DSA-44 and `0xc4` SLH-DSA-SHA2-128s depth 2 / `65 B` control blocks), mandatory orthogonality guard (`>= 2` leaves across `>= 2` distinct `HardnessAssumption` values, rejecting single-leaf `m = 0` trees and `0xc6` leaves), BIP-350 `Bech32m` (`bc1z...`, `tb1z...`, `bcrt1z...`) & 34-byte `ScriptPubKey` (`0x52 0x20 <M>`) encoding/decoding, and panic-free constant-time (`subtle::ConstantTimeEq`) witness verification returning consumed `VCU`.

## 2. Deliverables & Paths

- `Cargo.toml` / `Cargo.lock` — added `crates/agile-p2mr-wallet` to workspace members, `bech32 = "0.11"`, and `[profile.dev.package.{fips204,fips205,sha2,sha3}] opt-level = 3` so 1,000-iteration SLH-DSA keygen tests complete quickly while keeping BitAgile crates unoptimized with full debug assertions.
- `crates/agile-p2mr-wallet/Cargo.toml` — crate manifest.
- `crates/agile-p2mr-wallet/src/lib.rs` — crate root (`#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]`).
- `crates/agile-p2mr-wallet/src/error.rs` — `AgileWalletError` (`thiserror`) covering `BIP-AgileHD`, `P2MR` codec/verifier, and lifecycle circuit-breaker domains.
- `crates/agile-p2mr-wallet/src/hd_derivation.rs` — `MasterExtendedSeed`, `DerivedHardenedNode`, `AgileDerivationPath`, `AgileNetwork`, `SuiteFamily`, `KeyRole`, `AddressKeyBundle`, `mnemonic_to_bip39_seed`, and `derive_address_bundle` (all secret holders wrapped in `Zeroizing` with `"<REDACTED>"` `Debug`).
- `crates/agile-p2mr-wallet/src/p2mr_tree.rs` — consensus-clean verifier & tree builder (`#![deny(clippy::unwrap_used, clippy::expect_used, clippy::float_arithmetic)]`), `AgileLeaf`, `CompactControlBlock`, `P2mrTreeBuilder`, `P2mrTree`, `encode_p2mr_address` / `decode_p2mr_address`, and `verify_p2mr_spend`.
- `crates/agile-p2mr-wallet/tests/p2mr_wallet_tests.rs` — test suite covering BIP-39 24-word KAT, official BIP-32 Test Vectors 1, 2, and 3 hardened-only paths, unhardened & reserved-suite rejection, orthogonality & single-leaf rejection, 3-leaf `0xc0`/`0xc2`/`0xc4` spend verification + 1-bit flip / parity-bit negative tests, and 1,000-iteration byte-identical derivation verification.

## 3. Verification Commands & Outputs

Executed on Apple M4 Pro (`rustc 1.95.0` / `cargo 1.95.0`):

- `cargo test --workspace`: **PASS** (`6 passed; 0 failed` in `agile-p2mr-wallet/tests/p2mr_wallet_tests.rs` including `thousand_repeated_derivations_are_byte_identical`; `6 passed; 0 failed` in `agile-primitives/tests/suites.rs`).
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS** (0 warnings, 0 errors, including `unwrap_used`, `expect_used`, and `float_arithmetic` denied in `p2mr_tree.rs`).
- `cargo fmt --all -- --check`: **PASS**.

## 4. Key Design Decisions

- **Standard BIP-32 `CKDpriv` via `secp256k1` scalar arithmetic**: Avoids hand-rolled big-integer modulo-`n` arithmetic while reproducing official BIP-32 Test Vectors 1, 2, and 3 bit-for-bit on hardened paths, preserving full compatibility with Spec 02 §3 Seed-Lifting research relations.
- **Deterministic Huffman pairing by witness weight**: `P2mrTreeBuilder` pairs the heaviest-witness (least frequently spent) subtrees first, naturally placing `0xc0` Schnorr (`96 B` witness) at depth 1 (`33 B` control block) and pairing `0xc2` ML-DSA-44 (`3,732 B`) with `0xc4` SLH-DSA-SHA2-128s (`7,888 B`) at depth 2 (`65 B` control blocks), matching Spec 01 §3.3 while generalizing cleanly to `N >= 2` leaves.
- **Consensus-grade verifier hygiene in `p2mr_tree.rs`**: Enforces `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::float_arithmetic)]`, checks `MAX_WITNESS_ELEMENT_BYTES = 16,384`, requires BIP-360 parity bit `c[0] & 1 == 1` and `1 <= m <= 128`, and uses `subtle::ConstantTimeEq` for both Merkle root and `pk_commitment` comparisons so `bitagile-ffi` can reuse `p2mr_tree` directly.

## 5. Deviations / Open Questions

- None. Stacked on `feat/s1a-agile-primitives` (PR #25) because `agile-p2mr-wallet` depends directly on `agile-primitives`.

## 6. Review Notes

- Branch: `feat/s1b-p2mr-hd-tree` (stacked on `feat/s1a-agile-primitives` at `b3d3217`).
- PR targets `feat/s1a-agile-primitives` until PR #25 merges into `main`; do not merge prematurely.

## 7. Next Steps

- Downstream Sprint 1C (`12-09-s1c-counter-wal-failover-router`) can build `counter_store.rs` and `failover_router.rs` directly inside `crates/agile-p2mr-wallet` on top of `feat/s1b-p2mr-hd-tree`.
