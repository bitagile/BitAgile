# Design: exposure scanner (binding)

## 1. Architecture

```text
tools/exposure-scanner/
├── Cargo.toml            # own [workspace]; deps: bitcoin, miniscript (descriptor parsing), serde, serde_json, clap, thiserror, reqwest (blocking, rustls) for esplora/rpc
├── src/main.rs           # CLI (clap)
├── src/input.rs          # address list + descriptor expansion
├── src/backend/mod.rs    # trait ChainBackend
├── src/backend/rpc.rs    # Bitcoin Core JSON-RPC
├── src/backend/esplora.rs
├── src/backend/fixture.rs# recorded JSON fixtures for tests
├── src/classify.rs       # pure function: (output type, history) -> (ExposureClass, RiskTier)
└── src/report.rs         # report.json + report.md
```

`classify.rs` must be a pure function with no I/O. Most tests target it.

`ChainBackend` returns, for each scriptPubKey:
- unspent outputs (outpoint, value in sats, height);
- whether any output to this scriptPubKey has **ever been spent**, plus the first spending txid;
- for P2SH/P2WSH, the revealed redeem or witness script, if it was ever spent.

How each backend gets this:
- **Bitcoin Core:** use `scantxoutset` with descriptors for unspent outputs. Spend history needs an address index, which Core doesn't have by default. So in RPC mode, history comes from a wallet imported as watch-only (`importdescriptors` into a dedicated, newly created descriptor wallet named `exposure-scan-<timestamp>`) followed by `listtransactions`/`listunspent`. Document the rescan cost. Never touch an existing wallet.
- **Esplora:** `/scripthash/:hash/txs` gives history and `/scripthash/:hash/utxo` gives unspent outputs.

## 2. Classification rules

| Class | Output type | Condition | Public key on chain? | Risk tier |
| :--- | :--- | :--- | :--- | :--- |
| `P2PK_EXPOSED` | P2PK (bare pubkey in scriptPubKey) | always | yes, permanently | **T1 critical**: long exposure. No hash-preimage rescue for non-HD keys (Spec 00 I4 exception) |
| `P2TR_KEYPATH_EXPOSED` | P2TR | always (the output key is in the scriptPubKey) | yes, the tweaked key | **T1 critical**: long exposure. Seed-preimage rescue may be possible if the wallet is HD/BIP-86 |
| `REUSED_HASH_EXPOSED` | P2PKH / P2WPKH / P2SH-P2WPKH | the address has unspent outputs **and** at least one earlier spend from the same scriptPubKey | yes, revealed by the earlier spend | **T1 critical**: long exposure |
| `SCRIPT_REVEALED` | P2SH / P2WSH (e.g. multisig) | unspent outputs **and** an earlier spend that revealed the script's pubkeys | yes | **T1 critical** |
| `HASH_PROTECTED` | P2PKH / P2WPKH / P2SH / P2WSH | unspent outputs, never spent from | no (hash only) | **T2 short-exposure only**: the key is exposed only during the spend's mempool window |
| `P2MR` | witness v2 | — | no | **T3 protected** (recorded only for signet/regtest; see note) |
| `EMPTY` | any | no unspent outputs | — | **none**: reported for completeness, excluded from totals |

Notes:
- Value at risk is the sum of unspent sats in each class.
- An xpub-derived descriptor where any child address is `REUSED_HASH_EXPOSED` also gets a descriptor-level flag. The reason: anyone holding the xpub can compute every child public key, so exposure of the xpub counts as exposure of all children. Report this as an advisory flag only; on-chain data can't detect it.
- `P2MR` on mainnet: Spec 01 forbids creating these outputs before activation. If one is found, flag `P2MR_PRE_ACTIVATION_UNSAFE` (anyone-can-spend under unupgraded rules) as **T1**.

## 3. report.json schema (version 1)

```json
{
  "schema_version": 1,
  "network": "mainnet|testnet|signet|regtest",
  "generated_at": "RFC3339",
  "backend": "bitcoind-rpc|esplora|fixture",
  "totals": { "<RiskTier>": { "sats": 0, "outputs": 0 }, "...": {} },
  "by_class": { "<ExposureClass>": { "sats": 0, "outputs": 0, "addresses": 0 } },
  "items": [
    {
      "address": "bc1...",
      "descriptor_ref": "optional index into input descriptors, never the raw xpub",
      "class": "<ExposureClass>",
      "tier": "T1|T2|T3|none",
      "unspent_sats": 0,
      "unspent_outputs": 0,
      "first_exposing_txid": "optional hex",
      "flags": ["XPUB_SIBLING_EXPOSED", "P2MR_PRE_ACTIVATION_UNSAFE"]
    }
  ],
  "failed_lookups": [ { "address": "...", "error": "..." } ]
}
```

## 4. Migration-priority guidance in report.md

Sort order:
1. T1 by value, descending.
2. T2 by value, descending.

The guidance text explains:
- T1: plan migration now. It will need a rescue path or a pre-S2 migration once a post-quantum output type activates.
- T2: avoid address reuse, and migrate when P2MR activates.

The wording must not claim P2MR is available on mainnet.
