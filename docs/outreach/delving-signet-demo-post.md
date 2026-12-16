# [Draft] Reproducing a Three-Break Post-Quantum Failover on Bitcoin Inquisition Signet (BIP-360 P2MR + Suite Lifecycle)

*Draft reproducible walkthrough for Delving Bitcoin. Committed in-repo for project-owner review only; not posted externally.*

## Summary

Following our earlier design note ([`delving-design-note.md`](./delving-design-note.md)), we ported BIP-360 v0.13.0 (`Pay-to-Merkle-Root`, `P2MR`) to Bitcoin Inquisition `29.x` (`3db09a1`) and layered an experimental deployment of BitAgile's three-state suite lifecycle (`S0 Active → S1 Drain-Only → S2 Disabled`), `OP_CHECKAGILESIG`, and two-dimensional `WU` + `80,000 VCU` block accounting on top.

This note documents a reproducible four-epoch "three algorithm breaks" rehearsal, measured verification timings and block-capacity limits on Apple M4 Pro, an empirical calibration finding on stateless `SLH-DSA-SHA2-128s` verification cost, and a leaf-version collision we encountered with Inquisition PR #119 (BIP-440/441).

Every patch, cross-implementation JSON vector, benchmark table, and container manifest is open source under MIT OR Apache-2.0 (code) and BSD-3-Clause (BIP/spec texts) at https://github.com/bitagile/BitAgile. There is no token, no fork coin, no protocol fee, and no patent claim.

### Prior art and credit

- **BIP-360 (`Pay-to-Merkle-Root`)**: Hunter Beast, Ethan Heilman, and Isabel Foxen Duke (`bitcoin/bips@c1adae92`, v0.13.0). Our Witness v2 Merkle rules and `39/39` conformance vectors come directly from the official BIP-360 specification and reference suite.
- **`jeanpablojp/bitcoin-p2mr`**: Jean-Pablo's MIT-licensed Bitcoin Core regtest implementation (`31bea03d`, Delving Bitcoin thread #2751), including the `PrecomputedTransactionData::Init()` Witness v2 sighash midstate fix, served as our baseline reference when backporting BIP-360 to Bitcoin Inquisition `29.x`.
- **BIP-361, SHRINCS, and SHRIMPS**: Our `S1` drain-only rule and `S2` commit-delay-reveal design generalize BIP-361's two-phase sunset across arbitrary signature suites; our anti-rollback WAL counter store anticipates compact stateful/hybrid hash schemes (SHRINCS/SHRIMPS) once their BIP specifications finalize.
- **Bitcoin Inquisition**: Anthony Towns (`bitcoin-inquisition/bitcoin`, `29.x` at `3db09a1b5821b049af295091055c39e0f80846c7`), whose `binana.py` Heretical deployment framework hosts both our clean BIP-360 port (`0001` patch) and our experimental lifecycle layer (`0002` + `0003` patches).

## 1. One-command reproduction

From a clean checkout of `bitagile/BitAgile`:

```bash
# 1. Verify cross-implementation JSON test vectors (both leaf profiles, zero private keys):
cargo test -p agile-p2mr-wallet --test signet_three_break_vectors --offline

# 2. Audit patch series 0001..0003 against Inquisition 3db09a1, BIP-325 challenge magic, and faucet tests:
bash scripts/reproduce_signet_demo.sh --dry-run

# 3. Run the full 4-epoch three-break rehearsal and regenerate WU/VCU benchmarks:
python3 tests/sim_algo_compromise.py --mode local-harness --iterations 100

# 4. Or spin up the isolated 3-node containerized Signet (signer + seed-1 + verifier):
bash scripts/reproduce_signet_demo.sh --local
```

Recorded artifact provenance (`Spec Draft v0.3.1`):

- Verified `main` commit (end-to-end 3-node Docker Signet repro + 5/5 CI green in Run `49751670042`): `635e697` (PR #46)
- Bitcoin Inquisition `29.x` base commit: `3db09a1b5821b049af295091055c39e0f80846c7`
- `libbitagile_verify.a` SHA-256 (release build, Apple M4 Pro `aarch64-apple-darwin`, Rust `1.95.0` with ARMv8 `+sha2`): `8323e0abe4ce920fee01f9b49490207ef57e0c0c9e92d80e087635df9dca30fd`
- Vector bundle: `tests/vectors/signet_three_break_repro.json`
- Hardware SHA-2 calibration report: `docs/benchmarks/aarch64-sha2-hw-accel.md`

## 2. What the four-epoch rehearsal tests

A single hardened `BIP-AgileHD` derivation tree builds one three-leaf Witness v2 `P2MR` output committing to three orthogonal hardness assumptions (Spec `Draft v0.3.1`, ADR 0002):

1. Depth 1: `0xc0` classical `secp256k1` Schnorr (`alg_tag = 0x00`, `33`-byte control block)
2. Depth 2: `0xc8` structured-lattice `ML-DSA-44` (FIPS 204, `alg_tag = 0x03`, `65`-byte control block)
3. Depth 2: `0xca` hash-only `SLH-DSA-SHA2-128s` (FIPS 205 stateless, `alg_tag = 0x12`, `65`-byte control block)

On Signet under `-bitagileleafprofile=default` (`v0.3.1` `(0xc0, 0xc8, 0xca)`), this produces a single unchanged receive address:

`tb1zuvlxrz8mvujdvw7fnhs5x5akp43wrxkhjx3v4qugseratj3d4zwsznm7j5`
(`merkle_root = e33e6188fb6724d63bc99de14353b60d62e19ad791a2ca83888647d5ca2da89d`)

Across four consecutive consensus epochs, the harness injects three cryptographic failures without rotating the receive address:

1. **Epoch 1 — All suites `S0 Active`**: The wallet spends via the depth-1 `0xc0` Schnorr leaf (`137 B` witness, `117 vB`).
2. **Epoch 2 — Break 1 (`0xc0 → S1 Isolated Drain-Only`)**: `0xc0` remains valid for spending existing inputs, but consensus enforces the `S1` Drain-Only Output Rule: every non-`OP_RETURN` output of a transaction spending an `S1` input must be Witness v2 `P2MR`. Attempts to send funds back to legacy `P2WPKH`, `P2TR`, or an `OP_RETURN`-only burn transaction are rejected with `InvalidS1DrainOutput`, while a self-healing `P2MR` drain confirms.
3. **Epoch 3 — Break 2 (`0xc0 → S2 Disabled`)**: Consensus disables `0xc0` (`SuiteDisabled`). Any spend using the `0xc0` leaf is rejected. Funds already sitting on the exact same `tb1z...` address remain spendable immediately through the depth-2 `0xc8` `ML-DSA-44` leaf (`3,844 B` witness, `1,055 vB`).
4. **Epoch 4 — Break 3 (`0xc8 → S2 Disabled` via on-chain canary fast-track + simulated WAL counter corruption)**: An on-chain canary witness triggers emergency `S2` disablement of `0xc8` after the configured grace window (with `OnDisconnectBlock` reorg rollback tested under C++20 ASan/UBSan). Simultaneously, we corrupt the local stateful counter WAL file on disk to simulate restoring a stale backup; the wallet detects the HMAC mismatch (`CounterRollbackDetected`), refuses stateful index reuse, and fails over cleanly to the stateless `0xca` `SLH-DSA-SHA2-128s` leaf (`7,998 B` witness, `2,094 vB`) on the same `tb1z...` address.

Result: **100% of funds on the original `tb1z...` address remain spendable across all three breaks with zero address rotation**, verified both in the local harness and on the live 3-node containerized Signet (`scripts/reproduce_signet_demo.sh --local`, PR #46), and all 11 negative consensus assertions (`InvalidS1DrainOutput`, `SuiteDisabled`, and `80,000 VCU` block-cap overflow at `1,334 × 60 = 80,040 VCU`) pass.

## 3. Measured 2D (`WU` + `VCU`) throughput and verification timings

Measurements below were collected via `bitagile-demo-cli bench-verify --iterations 200` (5 warmup runs + 200 timed single-core verifications per suite) on an Apple M4 Pro with ARMv8 `+sha2` hardware acceleration enabled (`.cargo/config.toml`), using `3,999,000 WU` usable block weight (`4,000,000 WU` minus `1,000 WU` header/coinbase overhead) and the `80,000 VCU` per-block verification budget:

| Epoch & Spend Path | Witness Bytes | Tx Weight / Size | Assigned `VCU` | Max Tx/Blk (`4M WU` vs `80k VCU`) | Binding Limit & 10-min TPS | Single-Core Verify (Median / p95, `+sha2`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Epoch 1**: `0xc0` Schnorr (`S0`) | `137 B` | `465 WU` / `117 vB` | `10 VCU` | `8,600` vs **`8,000`** | `VCU`-bound (`13.33 TPS`) | `15.96 µs` / `16.04 µs` |
| **Epoch 2**: `0xc0` Schnorr (`S1` + `OP_RETURN`) | `137 B` | `629 WU` / `158 vB` | `10 VCU` | **`6,357`** vs `8,000` | `WU`-bound (`10.60 TPS`) | `15.96 µs` / `16.04 µs` |
| **Epoch 3**: `0xc8` `ML-DSA-44` (`S0`) | `3,844 B` | `4,220 WU` / `1,055 vB` | `15 VCU` | **`947`** vs `5,333` | `WU`-bound (`1.58 TPS`) | `59.17 µs` / `83.08 µs` |
| **Epoch 4**: `0xca` `SLH-DSA-SHA2-128s` (`S0`) | `7,998 B` | `8,374 WU` / `2,094 vB` | `60 VCU` | **`477`** vs `1,333` | `WU`-bound (`0.80 TPS`) | `116.38 µs` / `117.46 µs` |

### Empirical calibration note on `SLH-DSA-SHA2-128s` (`0xca`, `alg_tag = 0x12`)

Spec 02 §4 defines `1 VCU = 5 µs` of worst-case single-core verification time (`80,000 VCU × 5 µs = 400 ms` per block) and initially budgeted `60 VCU` (`300 µs`) for compact hash-based schemes (`SHRIMPS`/`SHRINCS`), leaving stateless `SLH-DSA-SHA2-128s` (`alg_tag = 0x12`) tagged for empirical calibration.

Three concrete findings emerge from our local Apple M4 Pro measurements and cross-platform GitHub Actions CI calibration (`docs/benchmarks/aarch64-sha2-hw-accel.md`, pinned Rust `1.95.0`, `200` timed iterations/suite across `AMD EPYC 9V45` `x86_64-linux`, `Apple M4 Pro`, and `Apple M1 Virtual` `aarch64-macos`, with `14/14` consensus digests matching bit-for-bit):

1. **ARMv8 `+sha2` closes the `aarch64` gap by `4.46×` (`117.46 µs` p95 on M4 Pro, `24 VCU <= 60 VCU`)**: Enabling `-C target-feature=+sha2` for `aarch64` builds activates `sha2 v0.10.9` hardware `SHA2` intrinsics, dropping Apple M4 Pro `0xca` verification from `523.96 µs` to **`116.38 µs` median / `117.46 µs` p95 (`24 VCU`, `56.03 ms` per `4 MWU` block)**, and cutting Apple M1 Virtual `0xca` p95 from `930.75 µs` (`443.97 ms` / `4 MWU`) down to **`341.38 µs` (`166.87 ms` / `4 MWU`, `69 VCU`)**.
2. **`x86_64` hardware `SHA-NI` verifies `SLH-DSA-SHA2-128s` in `196.87 µs` (`41 VCU <= 60 VCU`)**: On `AMD EPYC 9V45` (`ubuntu-24.04`), `sha2 v0.10.9` activates `x86_64` hardware `SHA-NI` intrinsics via `cpufeatures`, verifying `0xc0` in `25.53 µs` median / `25.61 µs` p95 (`6 VCU`), `0xc8` `ML-DSA-44` in `76.86 µs` / `82.53 µs` (`17 VCU`), and `0xca` `SLH-DSA-SHA2-128s` in **`196.87 µs` median / `204.78 µs` p95 (`41 VCU`)**, verifying a full `4 MWU` block of `477` single-input `0xca` transactions in **`97.68 ms`** single-core.
3. **Software-SHA fallback still informs conservative `VCU` calibration**: On older CPUs lacking both `SHA-NI` and ARMv8 `SHA2` crypto extensions (modeled by portable software `SHA-256` on Apple M1 Virtual at `930.75 µs` p95 / `187 VCU` / `443.97 ms` per `4 MWU` block), `0xca` approaches the `400 ms` single-core ceiling. With hardware SHA-2 enabled across modern `x86_64` and `aarch64` nodes, `ML-DSA-44` (`0x03`) fits comfortably inside `17–25 VCU`, while stateless `SLH-DSA-SHA2-128s` (`0x12`) fits inside `60–70 VCU` on hardware-accelerated nodes (`24 VCU` M4 Pro, `41 VCU` EPYC, `69 VCU` M1 Virtual) or `187–200 VCU` if anchored to non-accelerated software SHA-256.

## 4. Co-deployment with Inquisition PR #119 (Tapleaf `0xc2` collision resolved in v0.3.1)

While preparing the Inquisition `29.x` patch series, we found that open Inquisition [PR #119 (`BIN-2026-0441-000`)](https://github.com/bitcoin-inquisition/bitcoin/pull/119) assigns Tapleaf version `0xc2` to BIP-440/441 (Script Restoration), colliding with Spec 01 v0.3.0's `LEAF_VERSION_LATTICE = 0xc2`.

In **Spec `Draft v0.3.1` (ADR 0002)**, we permanently resolved this collision:

1. BitAgile leaf execution is gated strictly to **Witness v2 (`P2MR`)** (`witversion == 2 && (flags & SCRIPT_VERIFY_BITAGILE)`), leaving Witness v1 (`P2TR`) untouched.
2. `-bitagileleafprofile=default` now permanently maps the three suites to `(0xc0, 0xc8, 0xca)` (`tb1zuvlxrz8mvujdvw7fnhs5x5akp43wrxkhjx3v4qugseratj3d4zwsznm7j5`), keeping `0xc2` and `0xc4` completely clear of BIP-440/441. Legacy v0.3.0 `(0xc0, 0xc2, 0xc4)` (`tb1zxym66m4pgrtx25qry9450raff53k9gtmmj22trugf8c2r2fshdsqmdtn0f`) remains available strictly via `-bitagileleafprofile=legacy_v030` for backwards-compatibility vector audits, and both profiles are frozen in `tests/vectors/signet_three_break_repro.json`.

## 5. Scope boundaries: what v1 omits (`0xc6` dropped; exposed-key `S2` freeze)

- **No `0xc6` / `OP_STARK_VERIFY` in v1 (ADR 0001)**: As reported in Phase 1 (`research/stark-spike/README.md`), RISC Zero 3.1.0 succinct proofs measured `223,402 B` (`3.41×` our `64 KB` ceiling) and `10.05–12.71 ms` verification (`> 4 ms` ceiling) with Poseidon2 commitments and `41.57`-bit proven soundness, while a wide-trace Plonky3 proxy measured `622,706–1,241,076 B` and `14.1–26.8 ms`. Leaf version `0xc6` is therefore unassigned and rejected by consensus in v1.
- **Exposed-key outputs at `S2` (Spec 02 §3.4)**: Without an on-chain zero-knowledge seed-preimage verifier in v1, outputs whose public key is already exposed on chain (`P2PK`, `P2TR` key-path outputs, reused hash-type addresses, revealed scripts) and that do not migrate during the `S0` or `S1` drain-only windows have no rescue path once `S2` activates and are frozen. Unexposed hash-type legacy outputs retain a design-level Commit-Delay-Reveal path (Spec 02 §3.1, parameters `[TBD]`), and a freeze leaves UTXOs intact in case a future rescue soft fork matures.

## Questions for reviewers

1. **Upstream BIP-360 Inquisition port (`0001` patch)**: Patch `0001-bip360-p2mr-v0.13-heretical.patch` is pure C++20 with zero Rust/FFI dependencies and passes all `39` official BIP-360 v0.13.0 vectors under `binana.py`. Would the BIP-360 authors, `jeanpablojp`, and Inquisition maintainers find a standalone upstream PR of `0001` useful?
2. **`alg_tag`-granular `VCU` table**: With hardware SHA-2 intrinsics (`SHA-NI` / ARMv8 `+sha2`), `477` single-input `0xca` transactions (`4 MWU`) verify in `56.03 ms` (M4 Pro), `97.68 ms` (EPYC `SHA-NI`), and `166.87 ms` (M1 Virtual), versus `443.97 ms` in portable software SHA-256. Should consensus `VCU` calibration anchor to hardware-accelerated modern CPUs (`60–70 VCU`) or non-accelerated software SHA-256 (`187–200 VCU`)?
3. **Canary fast-track reorg semantics**: Patch `0003` latches an on-chain canary solution at `H_break`, activates `S2` at `H_break + grace_blocks`, and unwinds the trigger if `H_break` is disconnected during a reorg. Are there edge cases where mempool policy during a shallow reorg around `H_break + grace_blocks` could create pinning or relay oscillation?
