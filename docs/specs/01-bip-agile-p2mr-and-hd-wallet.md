# Spec 01: BIP-AgileHD Orthogonal Key Derivation and the BitAgile P2MR Profile

- **Status**: Draft v0.3.1
- **Updated**: 2026-12-13 (v0.3.1: post-quantum `P2MR` leaf versions renumbered from `(0xc2, 0xc4)` to `(0xc8, 0xca)` to leave `0xc2`/`0xc4` clear for BIP-441 and upstream Script revisions, and §3.2 `SHAKE256` keygen decoupled from wire `leaf_version` via `suite_family_id`, per [ADR 0002](../adr/0002-p2mr-leaf-version-renumbering.md); `0xc6` remains reserved per [ADR 0001](../adr/0001-stark-verifier-architecture.md))
- **Depends on**: `Spec 00`
- **Related standards**: BIP-32, BIP-39, BIP-340, BIP-341, BIP-342, BIP-350 (Bech32m), BIP-360 (`P2MR`, Draft), BIP-441 (Draft), FIPS 204, FIPS 205, FIPS 206 (draft)

## 1. Witness v2 `P2MR` Outputs and Witness Structure

BitAgile is a **profile on top of BIP-360**. It uses BIP-360's output format, leaf hashing, branch hashing, and control-block format without modification. It adds only two things:

1. Meaning for new post-quantum leaf versions (`0xc8`, `0xca`; §2). BIP-360 already treats these as succeeding unconditionally until a soft fork gives them meaning.
2. The semantics of `OP_CHECKAGILESIG` inside those leaf versions.

Leaf versions `0xc2` and `0xc4` are intentionally left **unassigned by BitAgile** so upstream Bitcoin Script revisions (such as BIP-440/441 Script Restoration under Tapleaf `0xc2`) can compose cleanly inside the same `P2MR` Merkle tree alongside BitAgile post-quantum recovery leaves ([ADR 0002](../adr/0002-p2mr-leaf-version-renumbering.md)).

Leaf version `0xc6` is **not** assigned by BitAgile v1. It stays reserved for a possible future proof-verifier leaf (Spec 03, research; [ADR 0001](../adr/0001-stark-verifier-architecture.md)). Wallets MUST NOT create `0xc6` leaves.

Leaf version `0xc0` keeps its BIP-342 tapscript semantics unchanged.

> **Pre-activation warning.** Until the BitAgile activation soft fork (Spec 00 §2.1), BIP-360 nodes treat leaves with version `0xc8` or `0xca` as unconditionally spendable. Such a leaf is then protected only by its script staying secret. Wallets MUST NOT create mainnet outputs that contain BitAgile leaf versions before activation. Use regtest or signet only.

### 1.1 ScriptPubKey and Address Encoding

As in BIP-360, a Witness v2 output has no key-path spend (unlike Taproot `P2TR`). The output contains only the 32-byte script-tree Merkle root `M`.

- **ScriptPubKey**: `OP_2 OP_PUSHBYTES_32 <32-byte Merkle root M>`, 34 bytes in total: `0x52 0x20 <M>`.
- **Address encoding**: BIP-350 `Bech32m`. The mainnet prefix is `bc1z...`; testnet/signet use `tb1z...` and regtest uses `bcrt1z...`.
- **Exposure properties**: Until the output is spent, the chain holds only a tagged SHA-256 hash and no algebraic public key. This protects against long-exposure quantum attacks on unspent outputs. It does **not** protect against short-exposure (mempool) attacks on the leaf being spent. Those require the spent leaf to use a post-quantum suite (`0xc8` or `0xca`).

### 1.2 Control Block and Merkle Path

A `P2MR` input's witness stack is:

```text
[ <suite-specific witness elements 1..k>, <leaf script S>, <control block C> ]
```

The control block follows BIP-360 exactly. Unlike BIP-341, it carries no 32-byte internal public key.

- **Length**: `1 + 32 * m` bytes, where `m` is the leaf's depth in the Merkle tree and `0 <= m <= 128` (per BIP-360).
- **First byte**: `c[0] = leaf_version | 0x01`. Per BIP-360, the lowest (parity) bit of `c[0]` is unused and **MUST be 1**. The leaf version is recovered as `leaf_version = c[0] & 0xfe`.
- **Remaining bytes**: `m` sibling hashes of 32 bytes each, `h_1, h_2, ..., h_m`.
- **Merkle root reconstruction**:
  1. Leaf hash: `k_0 = TaggedHash("TapLeaf", leaf_version || compact_size(len(S)) || S)`.
  2. For `i = 1..m`, branch hashes are formed in lexicographic order: `k_i = TaggedHash("TapBranch", min(k_{i-1}, h_i) || max(k_{i-1}, h_i))`.
  3. The spend is valid only if `k_m == M`. Implementations compare in constant time (Spec 04 §3.2).

**BitAgile restriction: `m >= 1`.** BIP-360 describes a depth-0 (single-leaf) tree as anyone-can-spend, with script execution skipped. BitAgile wallets MUST NOT construct single-leaf trees. Every BitAgile tree has at least two leaves, which invariant I2 requires anyway, so every leaf has `m >= 1`.

## 2. `leaf_version` Cipher Suite Registry

BitAgile uses the even `leaf_version` value as the first-level dispatch table for verification engines. This lets several engines share one unchanged output format.

| `leaf_version` | Suite | Hardness assumption | Algorithm identifier on the stack (`alg_tag`) | Typical public key + signature size |
| :--- | :--- | :--- | :--- | :--- |
| `0xc0` | `SUITE_CLASSICAL` | `secp256k1` ECDLP | BIP-342 `OP_CHECKSIG` (BIP-340 Schnorr) | `32 B + 64 B = 96 B` |
| `0xc2`, `0xc4` | Unassigned by BitAgile | — | Left clear for upstream Bitcoin Script revisions (such as BIP-440/441 Script Restoration under Tapleaf `0xc2`; ADR 0002). | — |
| `0xc6` | Reserved | Reserved | None in v1. Reserved for a possible future proof-verifier leaf (Spec 03, research). Per BIP-360 it succeeds unconditionally until a soft fork gives it meaning; wallets MUST NOT create `0xc6` leaves. | n/a. Phase 1 measured proofs of 223,300–224,260 B and did not propose the leaf (ADR 0001) |
| `0xc8` | `SUITE_LATTICE` | Structured lattice (NTRU / MLWE) | `0x01`: FN-DSA-512<br>`0x02`: FN-DSA-1024<br>`0x03`: ML-DSA-44<br>`0x04`: ML-DSA-65 | `897 B + 666 B = 1,563 B` (FN-DSA-512, FIPS 206 draft)<br>`1,312 B + 2,420 B = 3,732 B` (ML-DSA-44, FIPS 204) |
| `0xca` | `SUITE_HASH_NATIVE` | Symmetric hash only (SHA-256) | `0x10`: SHRINCS (stateful with stateless fallback)<br>`0x11`: SHRIMPS (multi-device stateful)<br>`0x12`: SLH-DSA-SHA2-128s | `48 B + 548 B = 596 B` (SHRINCS stateful)[^shrincs]<br>`48 B + 2,564 B = 2,612 B` (SHRIMPS)[^shrimps]<br>`32 B + 7,856 B = 7,888 B` (SLH-DSA-SHA2-128s, FIPS 205) |
| `0xcc..0xfe` (even) | `SUITE_RESERVED` | Reserved | None. Per BIP-360, unknown leaf versions succeed unconditionally, so a future soft fork can give them meaning. | TBD |

[^shrincs]: Blockstream draft BIP for `OP_CHECKSHRINCS`: 548 B stateful signature, 48 B public key, 5,777 B stateless fallback. These figures are parameter-dependent and differ between drafts: the original SHRINCS post reports ~324 B stateful (growing ~16 B per signature), and another source reports a ~4,336 B fallback. See Spec 00 §7, references [3] and [4].
[^shrimps]: Blockstream SHRIMPS post: 2,564 B signature with `n_dev = 2^10` and `n_dsig = 1`. This is parameter-dependent. The 48 B SHRIMPS public key is assumed to match SHRINCS `[CITATION NEEDED]`. See Spec 00 §7, reference [5].

### 2.1 Minimal Leaf Script Templates

In leaf versions `0xc8` and `0xca`, the standard single-signature leaf script is:

```text
<alg_tag: 1 byte> <pk_commitment: 32 bytes> OP_CHECKAGILESIG
```

It is serialized as exactly `OP_PUSHBYTES_1 <alg_tag> OP_PUSHBYTES_32 <pk_commitment> OP_CHECKAGILESIG`, i.e. `0x01 <alg_tag> 0x20 <pk_commitment> OP_CHECKAGILESIG`. This is a fixed **36-byte** leaf script (2 + 33 + 1 bytes). `alg_tag` is always pushed with `OP_PUSHBYTES_1`, even where a small-integer opcode would be shorter, so that every such leaf has the same length.

**Unknown `alg_tag` values.** If `OP_CHECKAGILESIG` executes under `0xc8` or `0xca` with an `alg_tag` that the current consensus rules don't assign, the opcode MUST behave like `OP_SUCCESSx`: the script succeeds unconditionally. This mirrors BIP-342's handling of unknown public-key types. A later soft fork can then assign the tag. Relay policy MUST treat such spends as non-standard, and wallets MUST NOT create outputs with unassigned tags. Adding a native `alg_tag` therefore takes a soft fork (Spec 00 §2.1).

Here `pk_commitment = TaggedHash("BitAgile/PK", alg_tag || raw_public_key)`. The full `raw_public_key` and the `signature` appear only at spend time, on the witness stack as `[ <signature>, <raw_public_key> ]`. The leaf script itself therefore has a constant size.

BitAgile v1 defines no leaf script template for `0xc6`. The research template is in Spec 03 §2.2.

## 3. `BIP-AgileHD`: Orthogonal Key Tree from One Mnemonic

Users keep their habit of backing up one 12- or 24-word BIP-39 mnemonic. To avoid a known risk of non-hardened elliptic-curve BIP-32 derivation (an exposed child public key plus a child private key reveals sibling keys), BitAgile requires **hardened derivation at every level**, followed by **algorithm-domain-separated seed expansion**.

### 3.1 Derivation Path

Derivation starts from the 64-byte BIP-39 seed `S`. Every step uses BIP-32 `CKDpriv` with hardened indices only (`index >= 2^31`). Each step is `HMAC-SHA512` keyed by the parent chain code over the parent private key. No step takes a public key as input, and no elliptic-curve point operations are involved.

```text
m / 360' / coin_type' / account' / suite_family' / role' / address_index'
```

Levels:

- `360'`: the BitAgile purpose. This value is provisional and is not registered.
- `coin_type'`: `0'` for Bitcoin mainnet; `1'` for testnet, signet, and regtest.
- `account'`: account index (`0'`, `1'`, ...).
- `suite_family'`: orthogonal cryptographic family:
  - `0'`: `secp256k1` classical Schnorr (`0xc0`)
  - `1'`: structured lattice (`FN-DSA` / `ML-DSA`, `0xc8`)
  - `2'`: hash-only signatures (`SHRINCS` / `SHRIMPS` / `SLH-DSA`, `0xca`)
  - `3'`: reserved and unused in v1 (formerly proposed for `0xc6` proof-verified suites; see Spec 03, research). Wallets MUST NOT derive keys under it.
- `role'`: `0'` external receive, `1'` internal change, `2'` emergency circuit-breaker rescue destination.
- `address_index'`: address index (`0'`, `1'`, ...).

`leaf_entropy_32` is the 32-byte private key `ser256(k)` at the `address_index'` node.

### 3.2 Domain-Separated Seed Derivation and Standardized Keygen

The domain-separated derivation is used **only** to produce a fixed-length seed for each algorithm. The seed is then passed to that algorithm's standardized seed-based key generation. BitAgile does not define its own keygen for any standardized algorithm.

```text
stream = SHAKE256("BitAgile-KeyGen-v1" || suite_family_id || alg_tag || leaf_entropy_32)
```

- `"BitAgile-KeyGen-v1"` is the 18-byte ASCII string, without a length prefix or terminator.
- `suite_family_id` is the immutable one-byte logical family identifier matching `suite_family'` in §3.1 (`0x01` for structured lattice, `0x02` for symmetric hash-only; [ADR 0002](../adr/0002-p2mr-leaf-version-renumbering.md) Sub-option K1). Decoupling `suite_family_id` from the wire script `leaf_version` (`0xc8`, `0xca`) guarantees that derived keypairs never change if wire `leaf_version` assignments are adjusted during BIP standardization.
- `alg_tag` is the one-byte registry value from §2.

Each algorithm consumes `stream` from its start, as follows.

| Algorithm | Seed taken from `stream` | Keygen |
| :--- | :--- | :--- |
| `0xc0` Schnorr | Not used. The BIP-340 secret key is `leaf_entropy_32` itself, which is a valid scalar by BIP-32 construction. | BIP-340 |
| ML-DSA-44 / ML-DSA-65 (`suite_family_id = 0x01`) | `ξ` = bytes `[0, 32)` | `ML-DSA.KeyGen_internal(ξ)` (FIPS 204) |
| SLH-DSA-SHA2-128s (`suite_family_id = 0x02`, `n = 16`) | `SK.seed` = bytes `[0, 16)`, `SK.prf` = bytes `[16, 32)`, `PK.seed` = bytes `[32, 48)`, in that order | `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` (FIPS 205) |
| FN-DSA-512 / FN-DSA-1024 (`suite_family_id = 0x01`) | 32-byte keygen seed = bytes `[0, 32)` | A single pinned reference FN-DSA keygen algorithm and implementation, with test vectors in `tests/vectors/` `[PENDING FIPS 206 FINAL]` |
| SHRINCS / SHRIMPS (`suite_family_id = 0x02`) | As many leading bytes as the referenced scheme specification defines for its seed inputs, in the order that specification gives | As defined by the referenced SHRINCS / SHRIMPS specification version `[PENDING SHRINCS/SHRIMPS BIP]` |

**FN-DSA note.** FIPS 206 is still a draft. FN-DSA keygen uses Gaussian sampling with floating-point arithmetic, and whether keygen is deterministic across implementations is implementation-defined. BitAgile therefore pins one named reference keygen and its test vectors. That implementation MUST use integer-only (emulated) floating-point arithmetic so that results are identical on every platform. Cross-wallet determinism of FN-DSA keys remains `[PENDING FIPS 206 FINAL]`. Until then, FN-DSA keys from BitAgile wallets might not be reproducible by a future FIPS 206 implementation.

**Determinism requirement.** Every conforming implementation MUST produce bit-identical `(pk, sk)` for the same mnemonic and path, so that recovery works across wallets.

### 3.3 Default Tree Layout

For each `address_index'`, the wallet builds the tree below. Leaves that are spent often and cheaply sit at shallow depth; fallback leaves sit deeper. Control-block size is `1 + 32 * m` bytes (§1.2). Every leaf has `m >= 1`.

**Default three-leaf tree:**

```text
                    [ P2MR Merkle root M ]
                     /                  \
      L1: 0xc0 Schnorr                  B1
      depth 1, control block 33 B      /    \
                         L2: 0xc8 lattice    L3: 0xca hash-only
                         (FN-DSA / ML-DSA)   (SHRINCS / SHRIMPS / SLH-DSA)
                         depth 2, 65 B       depth 2, 65 B
```

| Leaf | Depth | Control block |
| :--- | :--- | :--- |
| `0xc0` | 1 | 33 B |
| `0xc8` | 2 | 65 B |
| `0xca` | 2 | 65 B |

v0.2.0 also defined an extended four-leaf tree with a `0xc6` leaf. It was removed in v0.3.0, because `0xc6` is not assigned (§2).

Spend-cost notes:

- While `secp256k1` is in `S0` (or `S1`), day-to-day spends use the depth-1 `0xc0` leaf with a 33-byte control block. Day-to-day spends then cost almost the same as today. Compared with a `P2TR` key-path spend, the `0xc0` leaf adds the 34-byte leaf script and the 33-byte control block. That is about 69 extra witness bytes in total including length prefixes, or about 17 vB.
- After `0xc0` reaches `S2`, the wallet switches to the depth-2 `0xc8` leaf. The control block grows by 32 bytes (to 65 B). The receive address `M` does not change.
- **Post-migration layout**: new addresses generated after `0xc0` enters `S1` SHOULD place `0xc8` at depth 1 and the hash-only leaf (`0xca`) at greater depth. Such trees still have to satisfy I2 (at least two orthogonal assumptions).

## 4. Anti-Rollback Requirements for Stateful Hash Signatures (`SHRIMPS`)

When the stateful compact hash signatures in `0xca` (`SHRINCS` / `SHRIMPS`) are used, rolling back the one-time-signature counter (WOTS+ / XMSS subtrees) and reusing a one-time key allows forgery. Wallets MUST apply these four rules.

1. **UTXO-once policy.** Wallets do not normally reuse addresses. If each `address_index'` is spent only once, the counter is always `0` and there is no state to synchronize.
2. **Hard device-slot isolation (`device_slot_id`).** For passive reuse (a third party pays the same address again), the wallet uses the `SHRIMPS` parameter set with `N_dev = 1024` independent device slots. On first unlock, each newly initialized or restored wallet device generates a random, unique `device_slot_id in [0, 1023]` and persists it. Each device has its own non-overlapping range of signing leaves, so devices do not need to synchronize state.
   - **`[OPEN ISSUE]`**: when `k` devices pick their slots at random, the chance that two of them collide is about `k^2 / 2048`. For two devices that is about 0.1%. A collision means one-time keys get reused. Slot allocation needs a collision-avoidance rule, for example assigning slots sequentially and recording them in the backup.
3. **Write-ahead monotonic lock.** Before any signature bytes are returned to memory, `sign()` MUST atomically write the incremented `(address_index, device_slot_id, next_counter)` to the encrypted state store with `fsync`, and check the generation UUID.
4. **Fall back to the stateless path if state is lost.** If the wallet detects that the local counter database is corrupt, or the generation check fails, it MUST permanently disable the stateful compact path for that key. It then spends through the stateless path derived from the same key seed: `SLH-DSA` or the `SHRINCS` stateless fallback (about 5,777 B[^shrincs]). That fallback must be reachable from the tree, either through the scheme's own stateless mode under the same public key (as in `SHRINCS`) or through a separate `SLH-DSA` leaf. **Losing state costs fee efficiency, never fund safety.**

## 5. Transparent Failover Selector (`FailoverSelector`)

Before building a witness, the wallet chooses a leaf deterministically. It uses a locally cached **Suite Health Manifest**, authenticated by a multisignature from several independent developer sources. The manifest is advisory: the lifecycle state that consensus enforces at the current height always takes precedence.

1. List every available leaf `L_i` in the Merkle tree of the UTXO being spent.
2. Drop leaves whose suite is currently `DisabledS2`.
3. If any remaining leaf is `ActiveS0`, sort the leaves by expected virtual size, `vbytes(L_i) = (witness_bytes(L_i) + control_block_bytes(L_i)) / 4`, in ascending order, and pick the cheapest `ActiveS0` leaf.
4. If a UTXO has only `IsolatedS1` leaves left, the wallet produces **self-healing change**. It pays the user's intended output as normal (if the recipient is already a qualifying `P2MR` address). It also forces the change output to a new-generation `P2MR` address whose tree leaves out the `S1` suite.
