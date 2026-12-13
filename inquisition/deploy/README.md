# BitAgile Public Signet Deployment & Third-Party Reproduction Guide (`Sprint 4'C`)

This directory contains the self-contained operational manifests for the **Public BitAgile Signet** (`research/inquisition/report.md` §6.2) and connects directly to the root third-party verifier (`scripts/reproduce_signet_demo.sh` and `docker-compose.signet-repro.yml`).

> **Governance Gate**: All manifests, container definitions, Linux service templates, and faucet services are committed and verified offline in-repo. Provisioning paid cloud VPS instances (`~$50-$105/month`) is strictly gated on explicit project-owner execution.

## 1. Network Isolation & Key Separation Architecture

1. **Deterministic P2P Magic Isolation (`signet_challenge_gen.py`)**:
   - Bitcoin Core's `CSignetParams` (`src/kernel/chainparams.cpp`) hashes the serialized `-signetchallenge` vector (`CompactSize(len) || script`) with `SHA256d` to derive the 4-byte P2P header magic `pchMessageStart`.
   - Using a dedicated BitAgile `1-of-2 OP_CHECKMULTISIG` challenge script (`71` bytes) produces a distinct `pchMessageStart` (`6817b919` for the local container rehearsal keys, versus `0a03cf40` on default BIP-325 Signet), preventing accidental peer cross-talk with default Signet or upstream Bitcoin Inquisition Signet without modifying P2P framing code.
   - Verify offline:
     ```bash
     python3 inquisition/deploy/signet_challenge_gen.py --self-test
     ```
2. **Strict Block-Signer Key Separation**:
   - **Isolated `signer` node (`1` host)**: Runs the node service plus the Signet block-signer loop (`contrib/signet/miner` with `bitcoin-util grind`, 10-minute target block spacing). Only this node holds a private signing key corresponding to `signetchallenge`.
   - **Public `seed-1` & `seed-2` nodes (`2` hosts)**: Run the node daemon only (miner loop disabled) and hold **zero** block-signing keys.
   - **RPC Credential Hygiene**: All nodes bind JSON-RPC strictly to `127.0.0.1:38332` and authenticate via ephemeral filesystem `.cookie` files (zero static `rpcpassword` secrets in config files or container layers).

## 2. Multi-Epoch Rate-Limited Faucet (`inquisition/deploy/faucet/`)

`faucet_server.py` is a zero-dependency Python 3 stdlib HTTP/JSON service (`127.0.0.1:8088`, designed to run behind an Nginx or Caddy TLS reverse proxy):

- **Pure-Python Bech32 / Bech32m Validation**: Validates Witness v2 `P2MR` (`tb1z...`, BIP-350 `Bech32m`), Witness v1 `P2TR` (`tb1p...`, `Bech32m`), and Witness v0 (`tb1q...`, BIP-173 `Bech32`) checksums and witness program lengths before invoking `bitcoin-cli` via `shell=False` argument arrays.
- **Hardened Headers & Rate Limiting**: Serves strict `'self'` / `'none'` `Content-Security-Policy` headers (zero external CDNs) and enforces dual per-IP and per-destination-address cooldown windows (`429 Too Many Requests` + `Retry-After`).
- **Lifecycle-Aware Dispensing**: Queries `getbitagileinfo` to display active `S0 / S1 / S2` suite states, raises an explicit `S1 Drain-Only` notice when `0xc0` is in `S1`, and rejects legacy `tb1q...`/`tb1p...` claims (`409 Conflict` `SuiteDisabled`) once `0xc0` enters `S2` while continuing to fund Witness v2 `tb1z...` `P2MR` outputs.
- Run the offline unit test suite:
  ```bash
  python3 -m unittest inquisition/deploy/faucet/test_faucet_server.py -v
  ```

## 3. One-Command Third-Party Reproduction (`scripts/reproduce_signet_demo.sh`)

External reviewers can verify the entire patch stack, container pinning, challenge isolation, and 4-epoch three-break failover rehearsal from a clean checkout:

1. **Offline dry-run & provenance audit (no Docker daemon required)**:
   ```bash
   bash scripts/reproduce_signet_demo.sh --dry-run
   ```
2. **Full local 3-node containerized Signet reproduction (`signer` + `seed-1` + `verifier`)**:
   ```bash
   bash scripts/reproduce_signet_demo.sh --local
   ```
   *(Pass `--local --no-docker` on machines without Docker to run the local deterministic consensus harness and `libbitagile_verify.a` SHA-256 verification directly.)*
3. **Live public BitAgile Signet verification**:
   ```bash
   bash scripts/reproduce_signet_demo.sh --public --rpc-url <PUBLIC_SIGNET_RPC_URL>
   ```

## 4. Public BitAgile Signet Infrastructure Footprint & Monthly Cost

Aligned with `research/inquisition/report.md` §6.2:

| Component | Technical Setup | Estimated Monthly Cost (USD) |
| :--- | :--- | :--- |
| **Signet Challenge Key** | `1-of-2 OP_CHECKMULTISIG` script via `signet_challenge_gen.py` (`SHA256d`-derived `pchMessageStart` P2P isolation) | **$0** |
| **Signer + 2 Seed Nodes** | 1 isolated block-signing node (`contrib/signet/miner`, 10-min spacing) + 2 public P2P/RPC seed VPS instances (`2 vCPU / 8 GB RAM / 80 GB NVMe`) | **$25 - $55 / month** |
| **Block Explorer** | Self-hosted `Esplora` / `mempool` indexer + UI (`4 vCPU / 8 GB RAM / 120 GB NVMe`) displaying Witness v2 `tb1z...` `P2MR` outputs and `getbitagileinfo` states | **$20 - $40 / month** |
| **Multi-Epoch Faucet** | `inquisition/deploy/faucet/faucet_server.py` colocated behind TLS reverse proxy dispensing `tb1z...` and `tb1q...`/`tb1p...` test coins | **$5 - $10 / month** |
| **Release Binaries** | Reproducible container builds (`inquisition/docker/Dockerfile.signet`) and signed release tarballs via GitHub Actions | **$0** |
| **Total Operating Cost** | **Complete public BitAgile Signet (3 nodes + explorer + faucet + binaries)** | **~$50 - $105 / month** |
