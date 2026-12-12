# Technical Design: Sprint 4′C — Public BitAgile Signet & Third-Party Repro Kit

## Topology & Security Isolation

- **Network Isolation**: Bitcoin Core's `CSignetParams` hashes `-signetchallenge` with `SHA256d` to derive the P2P message header magic. Using a dedicated BitAgile `1-of-2 OP_CHECKMULTISIG` challenge script prevents accidental peer cross-talk with default Signet or upstream Inquisition Signet without patching P2P code.
- **Signer Key Separation**: Only the `signer` node holds the Signet block-signing key (used strictly by `contrib/signet/miner`); the two public seed nodes (`seed-1`, `seed-2`) and the faucet RPC wallet hold zero block-signing keys.
- **Faucet Hardening**: Stdlib `http.server` bound to `127.0.0.1:8088` behind Nginx/Caddy TLS, validating `tb1z...` / `tb1q...` / `tb1p...` Bech32/Bech32m checksums in pure Python before invoking parameterized `bitcoin-cli` argument arrays (zero `shell=True` command injection surface), capped at `1` claim per IP/address cooldown window.
