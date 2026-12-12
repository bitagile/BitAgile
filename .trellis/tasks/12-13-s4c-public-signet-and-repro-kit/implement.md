# Implementation Plan: Sprint 4′C (`12-13-s4c-public-signet-and-repro-kit`)

1. **Challenge Generator & Node Templates**:
   - Implement `inquisition/deploy/signet_challenge_gen.py`, `bitcoin.signet.conf.template`, and `systemd/*.service` unit files.
2. **Stdlib Faucet & Unit Tests**:
   - Implement `inquisition/deploy/faucet/faucet_server.py` (with pure-Python Bech32/Bech32m validation, strict `'self'` CSP, and `getbitagileinfo` banner) + `test_faucet_server.py`.
3. **Third-Party Reproduction Kit**:
   - Write `docker-compose.signet-repro.yml` and `scripts/reproduce_signet_demo.sh` supporting `--local`, `--public`, and `--dry-run`.
   - Document operator deployment & cost breakdown (`~$50–$105/month`) in `inquisition/deploy/README.md`.
4. **Verification & Handoff**:
   - Run all self-tests and `unittest` checks; write 7-section `.trellis/tasks/12-13-s4c-public-signet-and-repro-kit/handoff.md`.
