# Handoff: Sprint 4′C — Public BitAgile Signet Deployment Manifests, Multi-Epoch Faucet & One-Command Reproduction Kit

## 1. Summary

Completed `12-13-s4c-public-signet-and-repro-kit` (Wave 2 of `12-13-sprint4-public-signet-demo`), delivering the self-contained **Public BitAgile Signet** infrastructure-as-code stack (`research/inquisition/report.md` §6.2), a hardened Python 3 stdlib multi-epoch Signet faucet supporting BIP-360 Witness v2 `P2MR` (`tb1z...`), and the one-command third-party reproduction kit (`docker-compose.signet-repro.yml` + `scripts/reproduce_signet_demo.sh`):

1. **Isolated Signet Challenge & Node Templates (`inquisition/deploy/`)**:
   - `signet_challenge_gen.py`: Validates compressed `secp256k1` operator public keys ($y^2 \equiv x^3 + 7 \pmod p$), builds canonical 71-byte `1-of-2 OP_CHECKMULTISIG` challenge scripts, and computes Bitcoin Core `CSignetParams`'s exact `SHA256d(CompactSize(len) || script)[0:4]` `pchMessageStart` magic (`0a03cf40` verified against BIP-325 reference; `6817b919 != 0a03cf40` for local container rehearsals).
   - `bitcoin.signet.conf.template` and `systemd/{bitagile-signetd.service, bitagile-signet-miner.service}`: Enforce loopback-only `.cookie` RPC authentication (zero static `rpcpassword`) and strict block-signer key separation (`1` isolated signer node vs. `2` read-only P2P/RPC seed nodes).
2. **Hardened Multi-Epoch Faucet (`inquisition/deploy/faucet/`)**:
   - `faucet_server.py`: 100% Python 3 stdlib HTTP/JSON service (`127.0.0.1:8088`) with pure-Python BIP-173 (`Bech32`) and BIP-350 (`Bech32m`) witness validation (`tb1z...` Witness v2 `P2MR`, `tb1p...` Witness v1 `P2TR`, `tb1q...` Witness v0), parameterized `bitcoin-cli` calls (`shell=False`), strict `'self'` / `'none'` `Content-Security-Policy` headers, dual IP + destination cooldown rate-limiting (`429`), live `getbitagileinfo` `S1 Drain-Only` status notices, and `S2` legacy claim blocking (`409` `SuiteDisabled`).
   - `test_faucet_server.py`: In-memory HTTP/1.1 wire-protocol unit suite exercising Bech32/Bech32m validation, CSP headers, dual rate-limiting, `S1` drain banner, and `S2` legacy guard without requiring loopback socket binding in air-gapped CI sandboxes.
3. **One-Command Third-Party Reproduction Kit (`docker-compose.signet-repro.yml` & `scripts/reproduce_signet_demo.sh`)**:
   - Supports `--dry-run`, `--local [--no-docker]`, and `--public --rpc-url <url>`, auditing zero `:latest` unpinned images and zero static passwords, running challenge + faucet tests, verifying sequential `0001 -> 0002 -> 0003` patch provenance against Bitcoin Inquisition `3db09a1b5821b049af295091055c39e0f80846c7`, and recording `libbitagile_verify.a` SHA-256.

## 2. Deliverables & Paths

Strictly scoped to `s4c` allowed paths (100% disjoint from `s4b` and `s4d`):

- `inquisition/deploy/README.md`
- `inquisition/deploy/signet_challenge_gen.py`
- `inquisition/deploy/bitcoin.signet.conf.template`
- `inquisition/deploy/systemd/bitagile-signetd.service`
- `inquisition/deploy/systemd/bitagile-signet-miner.service`
- `inquisition/deploy/faucet/faucet_server.py`
- `inquisition/deploy/faucet/test_faucet_server.py`
- `docker-compose.signet-repro.yml`
- `scripts/reproduce_signet_demo.sh`
- `.trellis/tasks/12-13-s4c-public-signet-and-repro-kit/{task.json, prd.md, design.md, implement.md, implement.jsonl, check.jsonl, handoff.md}`

## 3. Verification Commands & Outputs

- `python3 inquisition/deploy/signet_challenge_gen.py --self-test`: **exit code 0** (`bip325_reference_magic_hex = 0a03cf40`, `local_rehearsal_bundle.pch_message_start_hex = 6817b919`, negative curve/prefix/duplicate checks PASS).
- `python3 -m unittest inquisition/deploy/faucet/test_faucet_server.py -v`: **exit code 0** (`Ran 4 tests in 0.002s — OK`).
- `bash -n scripts/reproduce_signet_demo.sh`: **exit code 0**.
- `bash scripts/reproduce_signet_demo.sh --dry-run`: **exit code 0** (`DRY-RUN RESULT: PASS`; verified container pinning, zero static passwords, BIP-325 challenge isolation, faucet unit suite, and `0001..0003` sequential patch apply against Inquisition `3db09a1b5821b049af295091055c39e0f80846c7`).

## 4. Key Design Decisions

- **Exact `CompactSize`-Prefixed `pchMessageStart` Calculation**: Verified directly against BIP-325's official `DEFAULT_SIGNET_CHALLENGE` (`0a03cf40`) so operator-generated `1-of-2` scripts match `CSignetParams` byte-for-byte.
- **Zero-Socket Air-Gapped HTTP Wire Testing**: `test_faucet_server.py` feeds raw HTTP/1.1 requests through `BaseHTTPRequestHandler` via an in-memory socket stream, validating real response status lines and headers inside network-disabled sandboxes.
- **Owner Cost Gate Respected**: Zero external cloud VPS instances provisioned; operator runbook and itemized `~$50-$105/month` budget documented in `inquisition/deploy/README.md`.

## 5. Acceptance Criteria Checklist (`prd.md`)

- [x] `python3 -m unittest inquisition/deploy/faucet/test_faucet_server.py -v` passes (rate-limiting, `tb1z...` Bech32m validation, CSP headers, and `S1` drain-only status reporting).
- [x] `python3 inquisition/deploy/signet_challenge_gen.py --self-test` verifies `1-of-2` challenge script assembly and `pchMessageStart` derivation.
- [x] `bash -n scripts/reproduce_signet_demo.sh` and `scripts/reproduce_signet_demo.sh --dry-run` succeed cleanly with zero unpinned image tags or hardcoded secrets.
- [x] No paid cloud VPS is provisioned without explicit project-owner execution.

## 6. Review Notes

- Branch: `feat/s4c-public-signet-and-repro-kit` (stacked on `feat/s4a-signet-runtime-packaging` `be3d8de` / PR #35).
- Zero path overlap with `feat/s4b-chaos-drill-and-benchmarks` (PR #36) or `feat/s4d-vectors-and-delving-post`.

## 7. Next Steps

- Pair with sibling Wave 2 branch `feat/s4d-vectors-and-delving-post` (`tests/vectors/signet_three_break_repro.json`, Rust vector conformance test, Delving walkthrough draft, and bilingual EN/ZH mining-pool briefings).
