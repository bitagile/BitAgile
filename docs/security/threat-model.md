# BitAgile Threat Model (`Spec Draft v0.3.0`)

- **Status**: Draft v1.0 for external cryptographic and consensus security review (`docs/credibility-plan.md`, Workstream **W3**, Milestone **M4 → M5**)
- **Protocol Baseline**: Spec Draft v0.3.0 (`docs/specs/00..04`; `0xc6` `OP_STARK_VERIFY` excluded from v1 scope per [`docs/adr/0001-stark-verifier-architecture.md`](../adr/0001-stark-verifier-architecture.md))
- **Disclosure Channel**: Private vulnerability reports MUST follow [`SECURITY.md`](../../SECURITY.md) (`security@bitagile.org` or GitHub Private Vulnerability Reporting)

## 1. Purpose and Scope

This document defines the adversary models, trust boundaries, security invariants, attack surfaces, mitigations, and explicit residual risks across the BitAgile v1 reference stack:

1. **`crates/agile-primitives`**: Cryptographic suite traits and implementations for `0xc0` (`secp256k1` BIP-340 Schnorr), `0xc2` (`ML-DSA-44`, FIPS 204), and `0xc4` (`SLH-DSA-SHA2-128s`, FIPS 205 stateless), including tagged public-key commitments `TaggedHash("BitAgile/PK", alg_tag || raw_pk)` and domain-separated `SHAKE256` keygen stream expansion.
2. **`crates/agile-p2mr-wallet`**: `BIP-AgileHD` all-hardened key derivation (`m/360'/coin_type'/account'/suite_family'/role'/address_index'`), Witness v2 `Pay-to-Merkle-Root (P2MR, BIP-360 v0.13.0)` tree builder and control-block verifier, `AtomicCounterStore` (`fsync` + atomic rename + `HMAC-SHA256` anti-rollback WAL with automatic stateless `SLH-DSA` fallback), and `FailoverSelector` (`S0 / S1 / S2` routing and `S1` self-healing change).
3. **`crates/bitagile-ffi` (`libbitagile_verify.a`)**: Panic-contained (`std::panic::catch_unwind`), integer-only (`#![deny(clippy::float_arithmetic)]`) C-FFI static verifier library bridging Rust verification to Bitcoin Inquisition `29.x`.
4. **`inquisition/` (`0001..0003` patches & `include/bitagile_consensus.h`)**: BIP-360 v0.13.0 Heretical deployment (`DEPLOYMENT_P2MR`), `OP_CHECKAGILESIG` (`0xba`) evaluation, height-scheduled and canary-triggered `S0 / S1 / S2` lifecycle enforcement (with `OnDisconnectBlock` reorg unwind), `S1` Drain-Only Output Rule, and per-block `80,000 VCU` verification cost accounting.

Out of scope for v1 consensus: on-chain STARK verification (`0xc6` / `OP_STARK_VERIFY`, moved to off-chain/future research under `research/stark-spike/` per ADR 0001), Lightning BOLT channel scripts, and embedded MCU hardware-wallet firmware.

## 2. System Architecture and Trust Boundaries

```text
+-----------------------------------------------------------------------------------+
| TB-1: User Secret Domain (In-Memory Wallet Process)                               |
|   BIP-39 Mnemonic -> 64B Seed -> Hardened BIP-32 (HMAC-SHA512) -> SHAKE256 Stream |
|   Zeroized on drop (`zeroize`); NEVER serialized to logs, JSON vectors, or stdout |
+------------------------------------+----------------------------------------------+
                                     |
             +-----------------------+-----------------------+
             |                                               |
             v                                               v
+----------------------------------------+   +--------------------------------------+
| TB-2: Local Persistence Boundary       |   | TB-3: Advisory Policy Feed Boundary  |
|   Counter WAL (`fsync` + `rename` +    |   |   Local `SuiteHealthPolicy` manifest |
|   `HMAC-SHA256` state MAC)             |   |   (advisory only; consensus height   |
|   Stale backup / bit-flip -> taints    |   |   rules always take precedence)      |
|   stateful path -> stateless SLH-DSA   |   +-------------------+------------------+
+----------------------------------------+                       |
                                                                 v
+-----------------------------------------------------------------------------------+
| TB-4: Untrusted P2P / Witness / C-FFI Consensus Boundary (`libbitagile_verify.a`) |
|   Untrusted C++ raw `(ptr, len)` slices -> non-null + alignment + `<= 65,536 B`   |
|   check BEFORE slice construction -> `catch_unwind` (`-1` on panic) ->            |
|   `ConstantTimeEq` Merkle root & `pk_commitment` -> 2D `4M WU` + `80,000 VCU` cap |
+------------------------------------+----------------------------------------------+
                                     |
                                     v
+-----------------------------------------------------------------------------------+
| TB-5: Chain Reorganization & Lifecycle Activation Boundary (`validation.cpp`)     |
|   Height-scheduled `-bitagilelifecycle` (`s2 >= s1`) + on-chain canary latch at   |
|   `H_break + grace_blocks` with deterministic `OnDisconnectBlock` reorg rollback  |
+-----------------------------------------------------------------------------------+
```

## 3. Adversary Capabilities and Threat Actors

| Actor ID | Adversary Profile | Assumed Capabilities | Constraints |
| :--- | :--- | :--- | :--- |
| **`A1` — Long-Exposure CRQC Adversary** | Cryptographically relevant quantum computer targeting on-chain exposed elliptic-curve keys | Runs Shor's algorithm offline with unbounded time against any public key already visible on chain (`P2PK`, `P2TR` key-path, reused `P2PKH`/`P2WPKH`, revealed scripts); can also break lattice assumptions in future crisis scenarios (`Epoch 4`). | Cannot invert `SHA-256`, `HMAC-SHA512`, or `SHAKE256` preimages beyond Grover's quadratic bound. |
| **`A2` — Short-Exposure Mempool Sniper** | Fast quantum or cryptanalytic adversary monitoring P2P transaction relay | Observes unconfirmed witnesses entering the mempool, attempts to recover the signing key within the confirmation window, and broadcasts a higher-fee RBF replacement paying to an attacker output. | Bounded by confirmation latency; cannot forge signatures for unbroken `S0` post-quantum leaves (`0xc2` or `0xc4`) or bypass a matured Commit-Delay-Reveal (`CDR`) commitment bound to `txid(R)`. |
| **`A3` — Consensus / FFI DoS & Split Adversary** | Malicious P2P peer or miner crafting adversarial transactions or blocks | Supplies malformed control blocks, oversized witnesses (`> 16 KiB` or `> 64 KiB`), non-canonical signatures, cross-platform edge cases, or blocks packed with CPU-heavy post-quantum verifications to stall validation or cause Rust-C++ consensus divergence. | Bounded by `4,000,000 WU` block weight and `80,000 VCU` block verification limits enforced by honest full nodes. |
| **`A4` — Stale-Backup / Disk Rollback Operator or Local Tamperer** | User restoring an older VM/disk snapshot, cloud-sync conflict, or local file corruption on the stateful counter WAL | Reverts `counter_state.json` to an earlier counter value, truncates the file mid-write, or flips bytes on disk. | Does not hold live memory process control during signing (if an attacker holds full root RCE in TB-1 during signing, mnemonic exfiltration is already possible). |
| **`A5` — Advisory Policy Downgrade Adversary** | Network MITM or compromised manifest mirror feeding stale `SuiteHealthPolicy` data to a wallet | Attempts to trick a wallet into signing with an `S1` or `S2` broken leaf, or into sending `S1` change back to a legacy script. | Cannot alter full-node consensus state (`TB-4`/`TB-5`). |

## 4. Security Invariants and Code Enforcement

| Invariant | Specification Source | Concrete Code Enforcement |
| :--- | :--- | :--- |
| **I1 — Single-Seed Hardened Isolation** | Spec 00 I1; Spec 01 §3.1–§3.2 | `hd_derivation.rs` rejects any index `< 0x8000_0000` (`UnhardenedDerivationForbidden`), never computes EC parent public keys during BIP-32 `HMAC-SHA512` steps, and expands post-quantum seeds via `SHAKE256("BitAgile-KeyGen-v1" \|\| suite_id \|\| alg_tag \|\| leaf_entropy_32)` into standard FIPS 204/205 internal keygen. |
| **I2 — Multi-Assumption Orthogonality (`>= 2` families, depth `m >= 1`)** | Spec 00 I2; Spec 01 §1.2 & §3.3; Spec 04 §3.2 rule 5 | `P2mrTreeBuilder::build()` deduplicates `HardnessAssumption` across leaves and rejects `< 2` orthogonal assumptions (`InsufficientOrthogonality`) as well as depth-0 (`m == 0`) single-leaf trees and reserved `0xc6` leaves. |
| **I3 — Constant-Size Leaf Commitment & No Pre-Spend Key Exposure** | Spec 01 §1.1 & §2.1 | Unspent `P2MR` outputs expose only `0x52 0x20 <32B Merkle root>`. Post-quantum leaves store `32`-byte `pk_commitment = TaggedHash("BitAgile/PK", alg_tag \|\| raw_pk)` inside fixed 36-byte scripts, keeping `1,312 B` `ML-DSA-44` keys off chain until spend time. |
| **I4 — Non-Confiscatory Failover (Subject to §3.4 Exposed-Key Freeze Exception)** | Spec 00 I4; Spec 02 §2.1 & §3.4 | Unspent 3-leaf `P2MR` outputs retain spendability across `0xc0 -> S2` and `0xc2 -> S2` via orthogonal depth-2 leaves without address rotation (`100%` survival verified in `tests/sim_algo_compromise.py`). |
| **I5 — Stateful Counter Anti-Rollback & Stateless Fallback** | Spec 01 §4; `.trellis/spec/backend/database-guidelines.md` | `AtomicCounterStore::advance_and_lock` writes temp state, calls `File::sync_all()`, atomically renames over the state file, and verifies `HMAC-SHA256` integrity before signing; any mismatch or rollback permanently taints the stateful slot and routes through stateless `SLH-DSA-SHA2-128s`. |
| **I6 — Zero-Panic, Bounded, Integer-Only C-FFI Boundary** | Spec 04 §3.2 rules 1–6 | Every `extern "C"` entrypoint in `crates/bitagile-ffi/src/lib.rs` wraps execution in `catch_unwind` (`BITAGILE_ERR_PANIC = -1`), checks pointer non-null/alignment and `len <= 65,536` prior to `slice::from_raw_parts`, compares digests via `subtle::ConstantTimeEq`, and forbids floating-point ops (`#![deny(clippy::float_arithmetic)]`). |

## 5. STRIDE and Attack-Surface Matrix

| ID | Threat / Attack Vector | Category | Actor | Mitigation in Code | Verification / Regression Test |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **T-01** | Non-hardened BIP-32 derivation leaks sibling/parent private scalar when child xpub + child broken EC scalar are combined | Information Disclosure | `A1` | Unhardened derivation indices are structurally rejected (`index & 0x8000_0000 == 0` -> `Err`); no xpub derivation API exists in `agile-p2mr-wallet`. | `p2mr_wallet_tests::rejects_unhardened_indices_and_reserved_v1_suites` |
| **T-02** | Cross-suite seed correlation between `0xc0`, `0xc2`, and `0xc4` derived from one mnemonic | Elevation of Privilege | `A1` | Distinct hardened `suite_family'` branches (`0'`, `1'`, `2'`) plus domain-separated `SHAKE256("BitAgile-KeyGen-v1" \|\| suite_id \|\| alg_tag \|\| leaf_entropy_32)`. | `suites::domain_separated_seed_derivation_varies_by_suite_and_tag` |
| **T-03** | Wallet constructs an all-lattice or single-leaf depth-0 `P2MR` tree that collapses under one assumption break | Tampering / Policy Bypass | `A1`, `A5` | `P2mrTreeBuilder::build()` enforces `>= 2` distinct `HardnessAssumption` values and `m >= 1`. | `p2mr_wallet_tests::enforces_orthogonality_and_rejects_single_leaf_or_same_assumption_trees` |
| **T-04** | BIP-360 v0.12.0 depth-0 (`m = 0`, 1-byte control block) auto-success bug allows signature-free spend on plain BIP-360 outputs | Spoofing / Consensus Bypass | `A3` | Implemented against **BIP-360 v0.13.0** (`bitcoin/bips@c1adae92`): depth-0 executes the leaf script under BIP-342 rules (`p2mr_spend_depth_zero_missing_signature` rejected); BitAgile profile additionally enforces `m >= 1`. | `bip360_vectors::bip360_spending_valid_and_invalid_vectors`; `ffi_tests::ffi_p2mr_depth_zero_vs_bitagile_depth_one_rules` |
| **T-05** | Control-block parity-bit malleability (`c[0] & 1 == 0`) or Merkle depth overflow (`m > 128`) | Tampering / Consensus Split | `A3` | `CompactControlBlock::from_bytes` enforces `(c[0] & 0x01) == 0x01`, `(len - 1) % 32 == 0`, and `m <= 128`. | `bip360_vectors`; `inquisition_consensus_asan_test.cpp` Suites 2–3 |
| **T-06** | `S1` Drain-Only bypass: transaction spends an `S1` input into a legacy `P2WPKH`/`P2TR` change output or `OP_RETURN`-only burn | Policy / Consensus Bypass | `A2`, `A5` | `check_s1_drain_outputs` requires every non-`OP_RETURN` output to match `0x52 0x20 <32B>` Witness v2 `P2MR` and requires at least one qualifying `P2MR` output (`InvalidS1DrainOutput`). | `signet_three_break_vectors` (`epoch2_negative_*`); ASan Suite 4 |
| **T-07** | Mempool quantum sniper replaces a bare `S2` spend via RBF after seeing the public key | Spoofing / Theft | `A2` | Bare `S2` spends are consensus-invalid (`SuiteDisabled`); `P2MR` wallet switches automatically to `S0` post-quantum leaf (`0xc2` or `0xc4`) prior to broadcast. | `sim_algo_compromise.py` Epochs 3–4; `signet_three_break_vectors` |
| **T-08** | Stale backup restore or bit-flip reuses a stateful hash-based one-time signature index | Key Compromise | `A4` | `AtomicCounterStore` verifies chained `HMAC-SHA256` over `(generation_uuid, key_id, device_slot_id, counter)`; any mismatch raises `CounterRollbackDetected`, taints the slot, and fails over to stateless `SLH-DSA-SHA2-128s`. | `sprint1c_failover_and_wal_tests::counter_wal_durability_and_rollback_tamper_truncation_stateless_fallback` |
| **T-09** | Untrusted C++ caller passes null pointer, misaligned struct, or `usize::MAX` length across FFI to trigger OOM or UB | Denial of Service / Memory Corruption | `A3` | `read_byte_slice` and `read_struct_ref` check `!ptr.is_null()`, `ptr.is_aligned()`, and `len <= 65,536` (`MAX_WITNESS_ELEMENT_BYTES = 16,384` for witness items) before `slice::from_raw_parts`. | `ffi_tests::ffi_null_and_bounds_defenses`; ASan/UBSan Suites 1 & 5 |
| **T-10** | Unexpected Rust panic unwinds across `extern "C"` into C++ `bitcoind` stack (Undefined Behavior) | Denial of Service / Crash | `A3` | Every `#[no_mangle] pub extern "C"` function uses `guard_ffi` (`std::panic::catch_unwind`), returning `BITAGILE_ERR_PANIC` (`-1`). | `ffi_tests::ffi_abi_version_and_catch_unwind_contract`; ASan Suite 1 |
| **T-11** | Asymmetric post-quantum CPU exhaustion block (packing slow hash/lattice verifications into 4 MWU) | Denial of Service | `A3` | Two-dimensional block cap (`weight <= 4,000,000 WU` AND `total_vcu <= 80,000 VCU`); `1,334 × 60 = 80,040 VCU` deterministically rejected (`bad-blk-vcu`). | `signet_three_break_vectors` (`bad_blk_vcu_cap_80040`); ASan Suite 5 |
| **T-12** | Floating-point rounding divergence between `x86_64` and `aarch64` validators | Consensus Split | `A3` | `#![deny(clippy::float_arithmetic)]` enforced across `agile-primitives`, `agile-p2mr-wallet`, and `bitagile-ffi`; 100% integer `VCU` accounting. | Workspace `cargo clippy -- -D warnings`; cross-platform CI matrix |
| **T-13** | Orphaned block carrying a canary witness permanently latches `S2` on nodes that saw the stale tip, splitting the chain after a reorg | Consensus Split | `A3` | `LifecycleScheduleTable::OnDisconnectBlock(height)` unwinds `canary_triggered_height` whenever `canary_triggered_height >= height`, restoring pre-break `S0/S1` state deterministically. | `inquisition_consensus_asan_test.cpp` Suite 6 (`RunSuite6RuntimeLifecycleAndCanaryReorg`) |
| **T-14** | Reserved `0xc6` leaf version or Tapleaf `0xc2` collision with BIP-440/441 causes unintended script execution | Consensus Ambiguity | `A3` | `0xc6` is explicitly rejected (`UnsupportedSuite`); BitAgile execution is scoped strictly to `witversion == 2`, with `-bitagileleafprofile=bip441compat` `(0xc8, 0xca)` and ADR 0002 renumbering eliminating Tapleaf `0xc2` overlap. | `signet_three_break_vectors` (`reserved_0xc6`); ASan Suite 6 |

## 6. Residual Risks and Open Pre-Mainnet Items

1. **Exposed-Key `S2` Freeze Exception (Spec 02 §3.4)**:
   - Without an on-chain zero-knowledge seed-preimage verifier in v1 (ADR 0001), any output whose public key is already exposed on chain (`P2PK`, `P2TR` key-path, reused addresses, revealed scripts) and that fails to migrate before `S2` is frozen at `S2`. Commit-Delay-Reveal (`CDR`, Spec 02 §3.1) protects only unexposed hash-type legacy outputs, and its concrete delay/expiry parameters (`CDR_DELAY`, `CDR_EXPIRY`, exposure-snapshot mechanism) remain `[TBD]` design items requiring BIP review.
2. **Microarchitectural Side-Channel Audit of Pure-Rust PQC Signing (`fips204` / `fips205`)**:
   - Consensus verification (`bitagile-ffi`) operates strictly on public transaction data (while using `subtle::ConstantTimeEq` for digest checks). However, wallet signing (`TB-1`) invokes upstream pure-Rust `fips204` (`v0.4.6`) and `fips205` (`v0.4.1`). External auditors must evaluate constant-time execution and stack zeroization along secret-dependent rejection-sampling paths in `ML-DSA-44` signing on shared or embedded hosts.
3. **Multi-Device `device_slot_id` Birthday Collision (`[OPEN ISSUE]`, Spec 01 §4 Rule 2)**:
   - Random allocation of `device_slot_id in [0, 1023]` across `k` independent devices importing the same mnemonic carries a `~k^2 / 2048` collision probability (`~0.1%` for `k = 2`). While v1 defaults to stateless `SLH-DSA-SHA2-128s` (`0xc4`, `alg_tag = 0x12`) where counter reuse cannot compromise keys, sequential or backup-recorded slot assignment MUST be finalized before enabling compact stateful `SHRIMPS` (`0x11`).
4. **Baseline `x86_64` Reference Hardware `VCU` Calibration for `SLH-DSA-SHA2-128s`**:
   - Apple M4 Pro single-core verification of `SLH-DSA-SHA2-128s` (`0xc4`, `alg_tag = 0x12`) measured `503.79 µs` median / `523.96 µs` p95 (`results/sprint4_chaos_benchmark.json`). Although `4,000,000 WU` already limits a block to `477` single-input `0xc4` transactions (`~240–250 ms` on M4 Pro), Spec 02 §4's `1 VCU = 5 µs` formula requires assigning an `alg_tag`-specific `VCU` cost (`>= 105 VCU` on M4 Pro; higher on baseline `x86_64` `[PENDING CI MEASUREMENT]`) before freezing consensus parameters.
5. **Advisory `SuiteHealthPolicy` Multisignature Distribution**:
   - In v1, `SuiteHealthPolicy` is passed explicitly via CLI/RPC or local configuration. Any future automated wallet feed must authenticate manifests with an `M-of-N` threshold across independent developer keys and treat the feed strictly as a tighter-only advisory floor beneath full-node consensus state.
