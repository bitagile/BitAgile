# Technical Design: Sprint 1B — `hd_derivation` & `p2mr_tree`

## Architecture & Data Structures

```text
crates/agile-p2mr-wallet/src/
├── lib.rs
├── error.rs           # AgileWalletError
├── hd_derivation.rs   # MasterExtendedSeed, AgileDerivationPath, derive_address_bundle()
└── p2mr_tree.rs       # AgileLeaf, P2mrTreeBuilder, P2mrTree, CompactControlBlock, verify_p2mr_spend()
```

## Key Technical Contracts

1. **Pure `HMAC-SHA512` Hardened Key Tree (`hd_derivation.rs`)**:
   - Root initialization (standard BIP-32): `I = HMAC-SHA512(key = b"Bitcoin seed", data = bip39_seed_64)`, then `(master_secret = I_L, master_chain_code = I_R)`, wrapped in `Zeroizing`. Fail if `I_L` is 0 or ≥ n.
   - Hardened child step (`index >= 0x8000_0000`, standard BIP-32 `CKDpriv`): `I = HMAC-SHA512(key = chain_code, data = 0x00 || ser256(k_par) || ser32(index))`, then `k_child = (parse256(I_L) + k_par) mod n` and `c_child = I_R`. If `I_L` ≥ n or `k_child` is 0, skip to the next index, as BIP-32 specifies.
   - `leaf_entropy_32 = ser256(k)` at the `address_index'` node, per Spec 01 §3.1 v0.2.0. The PQ seeds come out of SHAKE256 (s1a), so the mod-n reduction doesn't bias them in any way that matters.
   - Use the `bitcoin` crate's `bip32` module, or `k256` scalar arithmetic. Don't hand-roll the modular addition.
2. **Script Leaf & Compact Control Block Codec (`p2mr_tree.rs`)**:
   - Opcode constants: `OP_2 = 0x52`, `OP_CHECKSIG = 0xac`, `OP_CHECKAGILESIG = 0xba`. (`OP_STARK_VERIFY` is not defined in v1, ADR 0001.)
   - BIP-360 leaf hash: `tagged_hash(b"TapLeaf", &[leaf_version] || compact_size(script.len()) || script)`, where `leaf_version = c[0] & 0xfe`.
   - `TapBranch` hash: `let (left, right) = if a <= b { (a, b) } else { (b, a) }; tagged_hash(b"TapBranch", left || right)`.
   - Compact Control Block verification checks `(cb.len() >= 1) && ((cb.len() - 1) % 32 == 0) && ((cb.len() - 1) / 32 >= 1) && ((cb.len() - 1) / 32 <= 128) && ((cb[0] & 1) == 1)` (BIP-360 parity bit MUST be 1, and BitAgile requires m ≥ 1) before reconstructing the root and comparing with `bool::from(computed_root.ct_eq(expected_merkle_root))`.
3. **Bech32m Encoding**:
   - Use the `bech32` crate (`Bech32m` checksum) with witness version `Fe32::try_from(2)` and 32-byte witness program `merkle_root`.
