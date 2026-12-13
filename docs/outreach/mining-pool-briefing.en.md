> **Draft for project-owner review — informational only (opens after M3 community review).**

# Technical Briefing for Mining Pool Operators: Post-Quantum Migration Proposals, Block Validation Bounds, and Fee-Weight Economics

- **Document status**: Informational technical briefing (Draft v0.3.0). Maintained alongside [`mining-pool-briefing.zh.md`](./mining-pool-briefing.zh.md); this English text is authoritative.
- **Purpose**: Explain on-chain quantum risk categories, how emerging Bitcoin upgrade proposals (BIP-360, BIP-361, and BitAgile's suite lifecycle) affect block template construction and validation latency, and what version-bits signalling entails. **This document does not ask any mining pool to signal for any proposal prior to open Bitcoin technical community review.**
- **Project commitments**: BitAgile proposes no token, no fork coin, no protocol fees, and no patents (`https://github.com/bitagile/BitAgile`).

## 1. Two distinct quantum risk timelines for Bitcoin

Quantum risk to Bitcoin signatures (`secp256k1` ECDSA and Schnorr) falls into two operationally distinct categories:

1. **Long-exposure risk (public key already visible on chain)**:
   - Early `P2PK` outputs, Taproot (`P2TR`, Witness v1) outputs, reused `P2PKH`/`P2WPKH` addresses after their first spend, and revealed multisig/Tapscript leaves expose raw elliptic-curve public keys permanently on chain.
   - An adversary with a cryptographically relevant quantum computer (CRQC) has unlimited offline time to derive private keys for these outputs. Early-era `P2PK` holdings alone are commonly cited at roughly `~1.7 million BTC` `[CITATION NEEDED — pending reproducible full-chain Exposure Dashboard v1 scan]`.
2. **Short-exposure risk (public key revealed only at spend time)**:
   - Unreused `P2PKH`, `P2WPKH`, `P2SH`, `P2WSH`, and Witness v2 `Pay-to-Merkle-Root (P2MR, BIP-360)` outputs hide public keys behind hashes until a spending transaction enters the mempool. Exploiting short-exposure inputs requires breaking a key within the block/mempool confirmation window.

## 2. How BIP-360, BIP-361, and BitAgile relate

BitAgile is designed to complement—not compete with—existing Bitcoin Improvement Proposals:

- **BIP-360 (`Pay-to-Merkle-Root`, Witness v2 `bc1z...` / `tb1z...`)**: Removes Taproot's vulnerable key-path public key while keeping script-tree Merkle commitments (`TapLeaf` / `TapBranch`).
- **BIP-361**: Proposes a phased sunset for classical `secp256k1` spends, restricting legacy flows before disabling bare classical signatures.
- **BitAgile (`Spec Draft v0.3.0`)**: Generalizes the sunset mechanism into a reusable three-state lifecycle (`S0 Active → S1 Drain-Only → S2 Disabled`) across multiple orthogonal hardness assumptions inside a single `P2MR` address:
  - `0xc0`: classical `secp256k1` Schnorr (depth 1, `117 vB` typical 1-in/1-out spend)
  - `0xc2` (or `0xc8` when co-deployed with BIP-441): lattice `ML-DSA-44` (FIPS 204)
  - `0xc4` (or `0xca` when co-deployed with BIP-441): hash-only `SLH-DSA-SHA2-128s` (FIPS 205 stateless)
  - *Note on `0xc6` (ADR 0001)*: Earlier drafts evaluated an on-chain STARK proof-verifier leaf (`0xc6`). Phase 1 measurements showed `223,402 B` proofs and `10.05–12.71 ms` single-proof verification in RISC Zero 3.1.0, exceeding strict block-validation bounds; `0xc6` is therefore **excluded** from the v1 proposal.

## 3. Block validation CPU bounds and orphan-rate protection (`WU` + `80,000 VCU`)

For mining pools, block template assembly and compact-block relay require predictable worst-case block verification latency so heavy post-quantum signatures cannot induce stale/orphan blocks.

BitAgile pairs Bitcoin's unchanged **`4,000,000 WU` (4 MWU)** block weight limit with a second consensus meter, **Verification Cost Units (`VCU`)**, capped at **`80,000 VCU` per block**:

- **Design bound**: `1 VCU = 5 µs` of worst-case single-core verification time on a reference CPU, bounding all VCU-metered signature checks in a full block to **`80,000 × 5 µs = 400 ms` single-core** (before multi-core parallel script verification across worker threads).
- **Measured single-core benchmarks** (Apple M4 Pro, `libbitagile_verify.a` SHA-256 `e133a644a79ea84c2e77d49c2d6298b39bbf1899acfb9fe2fb362c393914b6c6`, commit `5926165963a4495d508041b82c41d7c8e25e82b1`, 100 timed iterations per suite; `3,999,000 WU` usable per block):

| Spend Suite & State | Witness Bytes | Tx Weight / Virtual Size | Assigned `VCU` | Max Tx/Blk (`4M WU` vs `80k VCU`) | Binding Block Limit | Single-Core Verify (Median / p95) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `0xc0` Schnorr (`S0` normal) | `137 B` | `465 WU` / `117 vB` | `10 VCU` | `8,600` vs **`8,000`** | `VCU`-bound | `16.33 µs` / `24.25 µs` |
| `0xc0` Schnorr (`S1` drain + `OP_RETURN`) | `137 B` | `629 WU` / `158 vB` | `10 VCU` | **`6,357`** vs `8,000` | `WU`-bound | `16.33 µs` / `24.25 µs` |
| `0xc2` `ML-DSA-44` (`S0` lattice failover) | `3,844 B` | `4,220 WU` / `1,055 vB` | `15 VCU` | **`947`** vs `5,333` | `WU`-bound | `61.54 µs` / `67.17 µs` |
| `0xc4` `SLH-DSA-SHA2-128s` (`S0` hash failover) | `7,998 B` | `8,374 WU` / `2,094 vB` | `60 VCU` | **`477`** vs `1,333` | `WU`-bound | `503.79 µs` / `523.96 µs` |

Key operational takeaways for pool infrastructure:

1. **Witness-weight limits and `x86_64` hardware `SHA-NI` keep heavy hash-based blocks fast on server CPUs**: Even if an entire `4,000,000 WU` block were filled exclusively with `SLH-DSA-SHA2-128s` transactions (`8,374 WU` each), at most `477` transactions fit in the block. In our cross-platform CI benchmark (`GitHub Actions Run 49060179121`, pinned Rust `1.95.0`, `200` timed iterations/suite), `AMD EPYC 9V45` (`x86_64-linux`, `libbitagile_verify.a` SHA-256 `7dfcf6fa62d53c68c0911caf18dc62b3795d8790ca06c1a381e677e28d22901e`, hardware `SHA-NI` active) verified `0xc0` in `25.53 µs` median / `25.61 µs` p95 (`6 VCU`), `0xc2` `ML-DSA-44` in `76.86 µs` / `82.53 µs` (`17 VCU`, `78.16 ms` per `4 MWU` block), and `0xc4` `SLH-DSA-SHA2-128s` in **`196.87 µs` median / `204.78 µs` p95 (`41 VCU`, `97.68 ms` single-core per `4 MWU` block)** — `2.56×` faster than Apple M4 Pro (`~240–250 ms`) and parallelizable across `bitcoind -par=N` worker threads. On virtualized `Apple M1` (`aarch64-macos`, SHA-256 `7ca03d534f558428ca07f818834c287daa0a4ba1839cf8ff20c0b94500feba31`, portable software `SHA-256` without `+sha2`), p95 latencies measured `28.88 µs` (`6 VCU`), `101.46 µs` (`21 VCU`), and `930.75 µs` (`187 VCU`, `443.97 ms` per `4 MWU` block), motivating conservative `VCU` calibration of `21–25 VCU` for `ML-DSA-44` and `187–200 VCU` for `SLH-DSA-SHA2-128s` prior to any mainnet BIP parameter freeze.
2. **Two-dimensional template selection (`getblocktemplate`)**: While normal `S0` and post-quantum `0xc2`/`0xc4` blocks are overwhelmingly `WU`-bound (preserving today's `sat/vB` fee sorting), high-density classical or compact-signature blocks approach the `80,000 VCU` cap first, requiring `getblocktemplate` knapsack selection to respect both `weight <= 4,000,000 WU` and `vcu <= 80,000`.

## 4. Fee economics and the `S1` / `S2` migration window

- **Preserved SegWit witness discount (`1 WU` per witness byte)**: Post-quantum witnesses stay in the discounted SegWit witness structure (`1,055 vB` for `ML-DSA-44`, `2,094 vB` for `SLH-DSA-SHA2-128s`), avoiding `4×` non-witness byte inflation while paying proportional fee revenue per `vB` to miners during migration waves.
- **No sudden UTXO shock during `S1`**: In `S1 Drain-Only`, classical `secp256k1` signatures remain valid for spending existing UTXOs (`117–158 vB`), provided non-`OP_RETURN` outputs pay into Witness v2 `P2MR` scripts. Only unmigrated outputs whose public keys are already exposed on chain become frozen at `S2` (Spec 02 §3.4) so forgeable coins cannot be stolen by quantum attackers.

## 5. Signet experimentation vs. mainnet version-bits signalling

- **Current status**: BitAgile's consensus patches (`0001..0003`) are deployed strictly for **Signet / Regtest testing** on top of Bitcoin Inquisition `29.x` (`3db09a1`) using Heretical / Signet parameters. Any pool engineer can verify the four-epoch rehearsal offline via `bash scripts/reproduce_signet_demo.sh --local`.
- **No signalling request**: Mainnet soft-fork activation (`BIP-9` / version bits) comes **only after** thorough public review on `bitcoin-dev` and Delving Bitcoin, multi-platform benchmarks, and independent cryptographic auditing. This briefing is purely informational to invite early operational feedback on block-template weight/VCU limits and relay latency.
