# `exposure-sweep` (BitAgile C3b Migration PSBT Builder)

Builds strictly **unsigned BIP-174 PSBTs** sweeping quantum-exposed Bitcoin UTXOs into a BIP-360 Witness v2 P2MR destination (`OP_2 <32-byte merkle_root>`, Bech32m `bc1z...` / `tb1z...` / `bcrt1z...`).

## Security Properties

- **Zero private-key handling**: Rejects WIFs and `xprv`/`tprv`/`yprv`/`zprv` extended private keys in CLI arguments or input files. Signing is always performed offline on a hardware wallet or air-gapped signer.
- **Strict BIP-360 P2MR destination validation**: Verifies Bech32m checksum, Witness version `2` (`1z...`), 32-byte Merkle root length, and network HRP match.
- **Integer-only fee & dust accounting**: Skips uneconomical inputs (`value <= input_vbytes * fee_rate`) and rejects outputs below `--dust-limit` (`546` sats default).
- **Pre-activation mainnet notice**: Emits an explicit warning when targeting `mainnet` before BIP-360 consensus activation.

## Example (Signet)

```bash
cd tools
cargo run -p exposure-sweep -- \
  --utxos ./exposed_utxos.json \
  --to tb1zuvlxrz8mvujdvw7fnhs5x5akp43wrxkhjx3v4qugseratj3d4zwsznm7j5 \
  --network signet \
  --min-tier t1 \
  --fee-rate 10 \
  --psbt-out /tmp/sweep.psbt \
  --summary-out /tmp/sweep_summary.json
```
