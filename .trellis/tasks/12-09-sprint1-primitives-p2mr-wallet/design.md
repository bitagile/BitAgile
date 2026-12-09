# Technical Design: Sprint 1 — Primitives & P2MR Wallet Core

## Architecture & Crate Boundaries

Sprint 1 establishes the bottom two layers of the BitAgile Rust workspace DAG:

```text
crates/agile-primitives   (Pure traits, deterministic DRBG, 0xc0/0xc2/0xc4 sign & verify, VCU metadata)
          ^
          |
crates/agile-p2mr-wallet  (BIP-AgileHD derivation, P2MR Merkle codec, atomic counter WAL, S0/S1/S2 router)
```

- `agile-primitives` remains completely free of filesystem I/O, logging side effects, and wallet state.
- `agile-p2mr-wallet` owns HD path traversal, Witness v2 `P2MR` tree assembly/verification, OS-synced monotonic counter files, and lifecycle-policy-driven spend leaf selection.

## Data Flow & Core Contracts

1. **Key Derivation Flow (`BIP-AgileHD`)**:
   `BIP-39 Seed (64 B)` -> Standard BIP-32 `CKDpriv`, hardened-only traversal `m/360'/coin'/account'/suite_family'/role'/index'` -> `leaf_entropy (32 B)` -> (Schnorr: `leaf_entropy` is the BIP-340 secret key; PQ suites: `SHAKE256("BitAgile-KeyGen-v1" || suite_id || alg_tag || leaf_entropy)` yields seeds for the standardized seed-based keygen) -> `AgileCryptoSuite::derive_keypair_from_stream`.
2. **Script Leaf & Merkle Tree Commitment (`Spec 01 §1–2`)**:
   - Leaf script (`35 B` for `0xc2`/`0xc4`): `[alg_tag (1 B), pk_commitment (32 B), OP_CHECKAGILESIG (1 B)]` with length push prefix, where `pk_commitment = TaggedHash("BitAgile/PK", alg_tag || raw_pk)`.
   - `0xc0` Classical leaf: standard 32-byte x-only Schnorr pubkey + `OP_CHECKSIG`.
   - Compact Control Block: `[leaf_version | 0x01] || sibling_hashes[0..m]` (BIP-360: parity bit MUST be 1; leaf hash tag `TapLeaf`; `1 + 32*m` bytes with `1 <= m <= 128`, saving the 32-byte Taproot internal key).
   - Output ScriptPubKey: `OP_2 (0x52) OP_PUSHBYTES_32 (0x20) <32-byte MerkleRoot>`, Bech32m Witness v2 (`bc1z...` / `bcrt1z...`).
3. **Lifecycle & Cost Accounting (`Spec 02 §2, §4`)**:
   - Every suite reports deterministic `vcu_cost()` (`10` Schnorr, `15` ML-DSA-44, SLH-DSA-SHA2-128s provisionally `60` `[UNMEASURED — Phase 1]`, per Spec 02 §4 v0.2.0) and `estimated_witness_bytes()`.
   - `FailoverSelector` ranks viable leaves by total virtual bytes (`(witness_bytes + control_block_bytes + 3) / 4`), filtering out `DisabledS2` suites and enforcing `P2MR`-only output scripts whenever an `IsolatedS1` leaf is spent.

## Key Trade-offs & Compatibility

- **Pure-Rust vs. C-Backed (`liboqs`) PQC Dependencies**: Pure-Rust crates (`secp256k1`, `ml-dsa` / `fips204`, `fn-dsa`, `slh-dsa` / `fips205`) eliminate external CMake/C toolchain fragility, guarantee deterministic integer verification without hidden C global state, and simplify Sprint 3 static FFI linking (`libbitagile_verify.a`).
- **Huffman Depth Layout**: Placing `0xc0` Schnorr at depth 1 (`33 B` control block) and `[0xc2 Lattice, 0xc4 Hash]` at depth 2 (`65 B` control block) minimizes everyday classical witness overhead while preserving two post-quantum orthogonal escape branches under the same address.

## Operational & Rollback Considerations

- Each child task (`12-09-s1a`, `12-09-s1b`, `12-09-s1c`) compiles and passes `cargo test` independently. If a downstream child task uncovers a trait ergonomics gap in `AgileCryptoSuite`, update `agile-primitives` with backward-compatible methods and re-run workspace tests before advancing.
