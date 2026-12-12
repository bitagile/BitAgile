# Bitcoin Quantum Exposure Dataset Methodology

- **Methodology Version**: `methodology_version: 1`
- **Dataset Schema Version**: `schema_version: 1` (`data/exposure/schema/dataset.v1.schema.json`)
- **Privacy Guarantee**: Published datasets under `data/exposure/` contain **aggregates only** (satoshi sums and output counts). No per-address, per-scriptPubKey, or per-outpoint records are ever emitted into published artifacts.

## 1. Threat Model: Long-Exposure vs. Short-Exposure Quantum Risk

Shor's algorithm recovers an elliptic-curve private scalar $k$ from its `secp256k1` public key $P = k \cdot G$, whereas symmetric hashes (`SHA-256`, `RIPEMD-160`) experience at most a quadratic Grover speedup and remain collision- and preimage-resistant. Bitcoin UTXOs therefore divide into two distinct quantum attack surfaces (`docs/specs/00-architecture-overview.md` §5):

- **Long-exposure (`T1` — Exposed at Rest)**: The `secp256k1` public key is already visible in the confirmed blockchain (either directly inside the locking `scriptPubKey` or inside the input/witness of a prior spend from the same `scriptPubKey`). An attacker with a cryptographically relevant quantum computer (CRQC) has unlimited offline time to solve $k$ and sweep the output.
- **Short-exposure (`T2` — Hash-Protected Until Spend)**: The locking `scriptPubKey` commits only to a 160-bit or 256-bit hash (`HASH160` or `SHA256`), and no output with that `scriptPubKey` has ever been spent in blocks `0..=H`. The public key is first revealed in the mempool when the owner broadcasts a spending transaction.
- **Post-Quantum / Key-Path-Free (`T3`)**: Witness v2 Pay-to-Merkle-Root (`P2MR`, BIP-360: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) outputs on networks where BIP-360 consensus rules are active (`signet` / `regtest`). Note that **before** BIP-360 activates on `main`, any 34-byte Witness v2 output on `main` is anyone-can-spend under BIP-141 unknown-witness rules and is therefore classified in tier **`T1`** rather than `T3`.

## 2. Classification Classes and Output Type Buckets

Every UTXO in Bitcoin Core's serialized UTXO snapshot (`dumptxoutset`, format version `2`, supported across Bitcoin Core `26.0`–`29.x`) is parsed into a canonical `OutputType` and classified via `exposure_core::classify_utxo(output_type, ever_spent, network)`:

| `OutputType` (`by_output_type`) | Script Template | `ever_spent == false` | `ever_spent == true` |
| :--- | :--- | :--- | :--- |
| `p2pk` | Compressed (`35 B`) or uncompressed (`67 B`) `<pubkey> OP_CHECKSIG` | `P2PK_EXPOSED` (`T1`) | `P2PK_EXPOSED` (`T1`) |
| `p2tr` | SegWit v1 Taproot (`OP_1 OP_PUSHBYTES_32 <tweaked_xonly_pk>`) | `P2TR_KEYPATH_EXPOSED` (`T1`) | `P2TR_KEYPATH_EXPOSED` (`T1`) |
| `p2pkh` | `OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG` | `HASH_PROTECTED` (`T2`) | `REUSED_HASH_EXPOSED` (`T1`) |
| `p2wpkh` | SegWit v0 (`OP_0 OP_PUSHBYTES_20 <20B>`) | `HASH_PROTECTED` (`T2`) | `REUSED_HASH_EXPOSED` (`T1`) |
| `p2sh` | `OP_HASH160 <20B> OP_EQUAL` | `HASH_PROTECTED` (`T2`) | `SCRIPT_REVEALED` (`T1`) |
| `p2wsh` | SegWit v0 (`OP_0 OP_PUSHBYTES_32 <32B>`) | `HASH_PROTECTED` (`T2`) | `SCRIPT_REVEALED` (`T1`) |
| `witness_v2` | SegWit v2 `P2MR` (`OP_2 OP_PUSHBYTES_32 <32B>`) | `P2MR` (`T1` on `main` pre-activation; `T3` on `signet`/`regtest`) | `P2MR` (`T1` on `main` pre-activation; `T3` on `signet`/`regtest`) |
| `nonstandard` | Bare multisig (`P2MS`), Pay-to-Anchor, unknown witness versions, or non-standard scripts | `OTHER` (`T2`) | `OTHER` (`T2`) |
| `op_return` | `OP_RETURN ...` (normally excluded from `coinsdb`; retained for exhaustive schema reconciliation) | `OTHER` (`T2`) | `OTHER` (`T2`) |

*(Note on nested `P2SH-P2WPKH` in full-chain snapshots)*: In the aggregate snapshot pass, an unspent `P2SH-P2WPKH` output has `ever_spent == false` and maps to `HASH_PROTECTED` (`T2`). Once any output with that `P2SH` `scriptPubKey` has been spent (`ever_spent == true`), both its `0x0014<20B>` redeem script and its inner 33-byte compressed public key have appeared on chain in the spending witness, placing it in **`T1`** (bucketed under `p2sh` / `SCRIPT_REVEALED` in full-chain mode so `by_output_type` reconciles 1-to-1 with raw `scriptPubKey` templates without storing variable-length witness scripts across 200M entries).

## 3. How `ever_spent` Is Determined

1. **Stage 1–2 (Distinct `scriptPubKey` Membership Set)**: The pipeline streams the `utxo.dat` snapshot at height $H$, computes the truncated 128-bit digest $k = \text{SHA256}(\text{scriptPubKey})[0..16]$ for every unspent coin, and builds a sorted, deduplicated in-memory array of 16-byte keys paired with a compact atomic bitset (`~3.23 GiB` RAM at $2 \times 10^8$ distinct scripts).
2. **Stage 3 (Full-Chain Spend-History Pass `0..=H`)**: Across every confirmed block from genesis (`0`) through `H`, the pipeline fetches `getblock <hash> 3` from an unpruned Bitcoin Core node (`verbosity = 3` includes `prevout.scriptPubKey.hex` on every non-coinbase input without requiring `-txindex=1`). For each non-coinbase input, $k = \text{SHA256}(\text{prevout.scriptPubKey})[0..16]$ is looked up via binary search; if present, its bit is atomically marked `ever_spent = true`.

## 4. Creation-Year Buckets and Early-Era ("Satoshi-Era") `P2PK` Convention

- **`by_creation_year`**: Every coin entry in `utxo.dat` carries the block height `nHeight` at which that output was created. Stage 3 records the block header `mediantime` / UTC `time` of every block `0..=H`. Each UTXO is bucketed into the four-digit UTC calendar year (`"2009"`, `"2010"`, ...) of its creation block, broken down by `T1`, `T2`, and `T3`.
- **`satoshi_era_p2pk` (`height_threshold = 54316` by default)**: Reports the subset of unspent `p2pk` outputs created at `height <= 54,316`. Block height **`54,316`** (mined May 3, 2010) is where the publicly documented "Patoshi" `extraNonce` / `nonce` mining fingerprint ends in Sergio Demián Lerner's 2013/2019 chain analysis (https://bitcoinwords.github.io/the-return-of-the-deniers-and-the-revenge-of-patoshi; see also Jameson Lopp's analysis at https://blog.lopp.net/was-satoshi-a-greedy-miner).
  - **Important clarifications**: Height `54,316` is **not** the end of calendar year 2010, and `satoshi_era_p2pk` counts **all** unspent `P2PK` coins created at or below `height_threshold` regardless of miner fingerprint. It is reported solely as a commonly cited research convention for early-era bare-key supply and makes **no claim about who owns or mined those coins**. The threshold is configurable via `--satoshi-height-threshold`.

## 5. Reconciliation, Rounding, and Reproducibility

- **Exact UTXO Reconciliation (R4)**: Prior to writing any dataset file, the pipeline verifies that `totals.sats` equals `gettxoutsetinfo("none")` `total_amount` in exact satoshis, `totals.outputs` equals `txouts`, and the snapshot's `base_blockhash` equals `getblockhash(H)`. Any discrepancy aborts the run without emitting output.
- **Integer Basis-Point Share**: `exposed_share_bp` reports `T1.sats / totals.sats` scaled by `10,000` and rounded **half-to-even** using pure 128-bit integer arithmetic (zero floating-point operations).
- **Byte-Identical Reproducibility (R5)**: Dataset JSON files sort all object keys lexicographically and exclude wall-clock timestamps. Runtime diagnostics (`generated_at`, `runtime_ms`, `peak_rss_bytes`) are written separately to `<height>-<blockhash12>.meta.json`, alongside `<height>-<blockhash12>.json.sha256`.

## 6. Limitations

1. **Lost, burned, or unspendable coins are counted**: Consensus cannot distinguish dormant keys held in cold storage from permanently lost private keys, provably unspendable scripts (such as counterfeit `P2PK` points or `P2PKH` burn addresses), or early coinbase keys that were never backed up. `T1` therefore represents an **upper bound** on economically stealable exposed supply.
2. **Off-chain `xpub` and channel exposure is invisible**: Sharing an extended public key (`xpub`/`zpub`) with an auditor, coordinator, or payment processor, or exchanging keys off chain inside Lightning / DLC channels, exposes public keys off chain even when on-chain `P2WPKH` outputs appear `HASH_PROTECTED` (`T2`). Conversely, a single spent child of an unhardened `xpub` combined with a leaked `xpub` compromises sibling children, which on-chain UTXO analysis alone cannot detect.
3. **All `P2TR` outputs count as `T1` (`P2TR_KEYPATH_EXPOSED`)**: A SegWit v1 Taproot `scriptPubKey` always publishes a 32-byte x-only `secp256k1` output key $Q$ on chain. Even if the holder discarded the internal private key (e.g., an unspendable NUMS internal point) and intends to spend exclusively through a hash-locked or post-quantum script leaf, a quantum attacker can still compute the discrete logarithm of $Q$ directly and sweep the UTXO via the Taproot key path.
4. **Partial key revelation in `P2SH` / `P2WSH` scripts**: Marking a reused `P2SH` or `P2WSH` script as `SCRIPT_REVEALED` (`T1`) reflects that the full witness/redeem script was revealed on chain. In standard $k$-of-$n$ multisig scripts, revealing the script exposes **all $n$ public keys** at once; however, in branching scripts (`OP_IF ... OP_ELSE ...`) where one branch checks a `HASH160(pubkey)` that was not taken, some branch keys may remain hashed. Conversely, unportioned bare multisig (`P2MS`) outputs fall under `nonstandard` / `OTHER` (`T2`) in schema v1 rather than `P2PK_EXPOSED`; bare multisig holds a tiny fraction of supply and can be broken out in a future `schema_version: 2`.
5. **128-bit membership hash collision bound**: Stage 2 indexes distinct `scriptPubKey`s by their 128-bit SHA-256 prefix ($2^{128} \approx 3.40 \times 10^{38}$ space). At $N = 2 \times 10^8$ distinct `scriptPubKey`s, the birthday-bound probability of even a single pair colliding within the UTXO set is bounded by $\frac{N(N-1)}{2 \cdot 2^{128}} \approx 5.88 \times 10^{-23} < 10^{-22}$ (and the false-positive probability across $\sim 2.5 \times 10^9$ historical inputs against $2 \times 10^8$ keys is $\frac{2.5 \times 10^9 \times 2 \times 10^8}{2^{128}} \approx 1.47 \times 10^{-21}$), which is astronomically negligible.
6. **Mempool-only exposure is excluded**: Datasets represent confirmed chain state at block height $H$ (`0..=H`). Public keys revealed only in unconfirmed mempool transactions (or replaced/evicted RBF attempts that never confirmed on the active chain up to $H$) are not counted as `ever_spent`.
