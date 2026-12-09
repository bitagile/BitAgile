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
   - Root initialization: `I = HMAC-SHA512(key = b"BitAgile seed v1", data = bip39_seed_64)` -> `(master_secret_32, master_chain_code_32)`, wrapped in `Zeroizing`.
   - Hardened child step (`index >= 0x8000_0000`): `I = HMAC-SHA512(key = chain_code, data = 0x00 || secret_32 || index.to_be_bytes())` -> `(child_secret_32, child_chain_code_32)`. Note that this mirrors BIP-32 hardened data layout without reducing modulo the `secp256k1` group order `n`, keeping full 256-bit uniform entropy for post-quantum DRBGs.
2. **Script Leaf & Compact Control Block Codec (`p2mr_tree.rs`)**:
   - Opcode constants: `OP_2 = 0x52`, `OP_CHECKSIG = 0xac`, `OP_CHECKAGILESIG = 0xba`, `OP_STARK_VERIFY = 0xbb`.
   - `TapLeaf/BitAgile` leaf hash: `tagged_hash(b"TapLeaf/BitAgile", &[leaf_version] || compact_size(script.len()) || script)`.
   - `TapBranch` hash: `let (left, right) = if a <= b { (a, b) } else { (b, a) }; tagged_hash(b"TapBranch", left || right)`.
   - Compact Control Block verification checks `(cb.len() >= 1) && ((cb.len() - 1) % 32 == 0) && ((cb.len() - 1) / 32 <= 128) && ((cb[0] & 1) == 0)` before reconstructing the root and comparing with `bool::from(computed_root.ct_eq(expected_merkle_root))`.
3. **Bech32m Encoding**:
   - Use the `bech32` crate (`Bech32m` checksum) with witness version `Fe32::try_from(2)` and 32-byte witness program `merkle_root`.
