# PRD: Sprint 1B — BIP-AgileHD All-Hardened Derivation & P2MR Merkle Codec

## Goal & User Value

Implement the `BIP-AgileHD` deterministic multi-assumption key tree (`hd_derivation.rs`) and Witness v2 `Pay-to-Merkle-Root (P2MR)` script tree & address codec (`p2mr_tree.rs`) inside `crates/agile-p2mr-wallet`, allowing a single BIP-39 mnemonic to produce Bech32m `bc1z...` / `bcrt1z...` addresses backed by a Huffman-optimal Merkle tree with mandatory mathematical orthogonality (`>= 2` distinct hardness assumptions) and compact `1 + 32*m` byte control blocks.

## Background & Dependencies

- **Prerequisite Child Task**: Requires `12-09-s1a-agile-primitives` completed (`AgileCryptoSuite`, `HardnessAssumption`, `tagged_hash`).
- Specified in `docs/specs/01-bip-agile-p2mr-and-hd-wallet.md` (§1, §2.1, §3.1–3.3) and `docs/specs/04-mvp-engineering-spec.md` (§3.2).
- Governed by `.trellis/spec/backend/quality-guidelines.md` (constant-time Merkle root equality via `subtle::ConstantTimeEq`, strict prohibition of single-assumption production trees, zero panics in control-block decoding).

## Functional Requirements

1. **All-Hardened `BIP-AgileHD` Derivation (`src/hd_derivation.rs`)**:
   - Accept a 64-byte BIP-39 seed (plus an optional BIP-39 mnemonic-to-seed helper) and traverse `m / 360' / coin_type' / account' / suite_family' / role' / address_index'` using **standard BIP-32 `CKDpriv`, hardened indices only**: master key = `HMAC-SHA512("Bitcoin seed", S)`, and the child key = `parse256(I_L) + k_par mod n`, following BIP-32's invalid-key rules. Spec 01 §3.1 (v0.2.0) defines `leaf_entropy_32 = ser256(k)` at the `address_index'` node.
   - Standard BIP-32 is required so that Seed-Lifting rescue proofs (Spec 02 §3) and existing BIP-32 libraries and test vectors apply unchanged.
   - Acceptance: the derivation must reproduce the official BIP-32 test vector 1 and 2 private keys for their hardened-only paths.
   - Reject any non-hardened path segment with `AgileWalletError::UnhardenedDerivationForbidden`.
   - Derive per-suite keypairs at each `(account', role', address_index')` across `suite_family'` `0'` (`SchnorrSecp256k1Suite`), `1'` (`MlDsa44Suite`), and `2'` (`SlhDsaSha2_128sSuite`).
2. **Witness v2 `P2MR` Merkle Tree Builder & Orthogonality Guard (`src/p2mr_tree.rs`)**:
   - Encode standard 36-byte agile script leaves (Spec 01 §2.1 v0.2.0) (`0x01 <alg_tag> 0x20 <32-byte pk_commitment> OP_CHECKAGILESIG`) for `0xc2`/`0xc4`, 34-byte classical Schnorr leaves (`0x20 <32-byte xonly_pk> OP_CHECKSIG`) for `0xc0`, and 67-byte STARK commitment leaves (`0x20 <air_vk_hash> 0x20 <pk_hash> OP_STARK_VERIFY`) for `0xc6`.
   - Compute BIP-360 leaf hashes, `TaggedHash("TapLeaf", leaf_version || compact_size(len) || script)`, and lexicographically sorted `TapBranch` internal hashes. These are byte-identical to BIP-360. Do not use a BitAgile-specific tag.
   - Reject trees with any leaf at depth 0 (`m = 0`). BIP-360 treats a single-leaf tree as anyone-can-spend.
   - Enforce `distinct_assumptions >= 2` inside `P2mrTreeBuilder::build()`, returning `Err(AgileWalletError::InsufficientOrthogonality)` if violated.
   - Support the canonical 3-leaf Huffman tree (`0xc0` at depth 1; `0xc2` and `0xc4` at depth 2).
3. **Bech32m Address & Compact Control Block Verification**:
   - Encode/decode Witness v2 ScriptPubKey (`0x52 0x20 <32-byte MerkleRoot>`) to/from BIP-350 Bech32m (`bc1z...` for Mainnet, `tb1z...` for Testnet/Signet, `bcrt1z...` for Regtest).
   - Serialize and verify compact control blocks (`[leaf_version | 0x01] || sibling_hashes[0..m]`, `1 + 32*m` bytes, `1 <= m <= 128`). The parity bit MUST be 1 per BIP-360, and the decoder rejects `c[0] & 0x01 == 0`. and full spend witness stacks `[sig, raw_pk, leaf_script, control_block]` (or `[sig, leaf_script, control_block]` for `0xc0`) using `subtle::ConstantTimeEq`.

## Acceptance Criteria

1. 1,000 repeated derivations from a fixed 24-word BIP-39 mnemonic produce byte-identical keys, Merkle root, and `bc1z...` / `bcrt1z...` Bech32m string.
2. Attempting to pass any unhardened child index (`< 0x8000_0000`) returns `Err(AgileWalletError::UnhardenedDerivationForbidden)`.
3. Attempting to call `P2mrTreeBuilder::build()` with only 1 leaf or with 2 leaves sharing `HardnessAssumption::StructuredLattice` (two `ML-DSA-44` leaves from different `address_index'` values) returns `Err(AgileWalletError::InsufficientOrthogonality)`.
4. Valid spend witnesses for depth-1 `0xc0` (`33 B` control block) and depth-2 `0xc2`/`0xc4` (`65 B` control block) all verify against the exact same 32-byte `P2MR` Merkle root, while any 1-bit mutation in `control_block`, `leaf_script`, `raw_pk`, or `sig` is rejected.

## Out of Scope

- Disk-backed monotonic counter WAL files (`counter_store.rs`) and `S0/S1/S2` policy routing (`failover_router.rs`), owned by `12-09-s1c-counter-wal-failover-router`.
