# PRD: Sprint 4′C — Public BitAgile Signet Deployment Manifests, Multi-Epoch Faucet & One-Command Reproduction Kit

## Goal & User Value

Provide the complete, self-contained **Public BitAgile Signet** operational stack (`research/inquisition/report.md` §6.2, `~$50–$105/month` target footprint) and the **one-command third-party reproduction kit** (`scripts/reproduce_signet_demo.sh` + `docker-compose.signet-repro.yml`), enabling any external reviewer to either spin up an isolated 3-node BitAgile Signet locally in containers or verify live blocks and `S0 -> S1 -> S2` transitions against the public Signet RPC/faucet endpoints.

## Allowed Paths

- `inquisition/deploy/README.md`
- `inquisition/deploy/signet_challenge_gen.py`
- `inquisition/deploy/bitcoin.signet.conf.template`
- `inquisition/deploy/systemd/bitagile-signetd.service`
- `inquisition/deploy/systemd/bitagile-signet-miner.service`
- `inquisition/deploy/faucet/faucet_server.py`
- `inquisition/deploy/faucet/test_faucet_server.py`
- `docker-compose.signet-repro.yml`
- `scripts/reproduce_signet_demo.sh`
- `.trellis/tasks/12-13-s4c-public-signet-and-repro-kit/handoff.md`

## Functional Requirements

1. **Isolated Custom Signet Network (`signet_challenge_gen.py` & `bitcoin.signet.conf.template`)**:
   - Deterministic/operator-configurable `1-of-2 OP_CHECKMULTISIG` `-signetchallenge` script generator outputting the exact `signetchallenge=<hex>` line and computing the resulting `SHA256d`-derived 4-byte P2P magic `pchMessageStart`, ensuring automatic P2P isolation from the default Bitcoin Inquisition Signet.
   - Standardizes scheduled demo epoch heights (or rolling demo window parameters) and `systemd` unit templates for 1 block-signing node (`contrib/signet/miner`, 10-minute target spacing) and 2 public read-only P2P/RPC seed nodes.
2. **Rate-Limited Multi-Epoch Signet Faucet (`inquisition/deploy/faucet/faucet_server.py`)**:
   - Python 3 stdlib HTTP/JSON service (`127.0.0.1` reverse-proxy bound, strict `'self'` CSP, IP + destination rate-limiting, zero external CDN dependencies) dispensing test coins to both Witness v2 `tb1z...` (`P2MR`) and legacy `tb1q...`/`tb1p...` addresses while displaying current `getbitagileinfo` suite states (`S0 / S1 / S2`) and active block height.
3. **One-Command Third-Party Reproduction Kit (`scripts/reproduce_signet_demo.sh` & `docker-compose.signet-repro.yml`)**:
   - `--local`: orchestrates a 3-container Signet topology (`signer`, `seed-1`, `verifier`), runs `tests/sim_algo_compromise.py` across all 4 epochs, checks `SHA256SUMS` of `libbitagile_verify.a`, and prints a pass/fail summary table.
   - `--public --rpc-url <url>`: connects an unprivileged verifier to the public BitAgile Signet endpoint, fetches the canonical rehearsal block heights/txids, and independently re-verifies every witness and `S0/S1/S2` transition locally.

## Acceptance Criteria

1. `python3 -m unittest inquisition/deploy/faucet/test_faucet_server.py -v` passes (rate-limiting, `tb1z...` Bech32m validation, CSP headers, and `S1` drain-only status reporting).
2. `python3 inquisition/deploy/signet_challenge_gen.py --self-test` verifies `1-of-2` challenge script assembly and `pchMessageStart` derivation.
3. `bash -n scripts/reproduce_signet_demo.sh` and `scripts/reproduce_signet_demo.sh --dry-run` succeed cleanly with zero unpinned image tags or hardcoded secrets.
4. No paid cloud VPS is provisioned without explicit project-owner execution.
