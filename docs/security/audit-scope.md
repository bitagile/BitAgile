# External Security Review Scope & Engagement Package (`Workstream W3`)

- **Status**: Ready for external reviewer scoping (`docs/credibility-plan.md`, Workstream **W3**, Milestone **M4 → M5**)
- **Companion Document**: [`docs/security/threat-model.md`](./threat-model.md)
- **Repository & License**: `https://github.com/bitagile/BitAgile` — Code: `MIT OR Apache-2.0`; Specs & BIPs: `BSD-3-Clause`
- **Private Disclosure**: `security@bitagile.org` and GitHub Private Vulnerability Reporting ([`SECURITY.md`](../../SECURITY.md))

## 1. Review Objectives

Before opening a public bug bounty (Credibility Plan Milestone **M5**) or proposing BitAgile consensus rules beyond experimental Signet testing, BitAgile seeks an independent cryptographic and consensus-engineering review of its Rust crates, C-FFI static verifier boundary, and Bitcoin Inquisition `29.x` consensus integration.

Specifically, reviewers are asked to assess:

1. **Cryptographic soundness and key-isolation fidelity** of `BIP-AgileHD` hardened-only key derivation, domain-separated `SHAKE256` seed expansion, FIPS 204 (`ML-DSA-44`) / FIPS 205 (`SLH-DSA-SHA2-128s`) / BIP-340 (`secp256k1` Schnorr) integration, and BIP-360 v0.13.0 `Pay-to-Merkle-Root (P2MR)` tree construction.
2. **State-persistence and failover safety** of the write-ahead monotonic counter store (`AtomicCounterStore`) and `FailoverSelector` across `S0 / S1 / S2` transitions and simulated backup-rollback corruption.
3. **Memory safety, panic containment, and determinism** across the Rust-to-C++ `extern "C"` FFI boundary (`libbitagile_verify.a`) and the C++20 consensus schedule/reorg engine (`bitagile_consensus.h` and patches `0001..0003`).
4. **Consensus-split and Denial-of-Service resistance** of the `S1` Drain-Only Output Rule, witness-triggered canary fast-track (`OnDisconnectBlock` reorg unwind), and 2D `4,000,000 WU` + `80,000 VCU` block verification limits.

## 2. In-Scope and Out-of-Scope Inventory

### 2.1 Primary In-Scope Code and Specifications

| Component | Paths | Language | Primary Security Focus |
| :--- | :--- | :--- | :--- |
| **Primitive Layer** | `crates/agile-primitives/src/{lib.rs, suite.rs, schnorr_secp.rs, lattice_pqc.rs, hash_shrimps.rs}` | Rust (`#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]`) | `SHAKE256` domain separation, `TaggedHash("BitAgile/PK", ...)`, FIPS 204/205 & BIP-340 keygen/sign/verify wrappers, secret zeroization, canonical signature length checks |
| **Wallet, Tree & WAL Layer** | `crates/agile-p2mr-wallet/src/{lib.rs, hd_derivation.rs, p2mr_tree.rs, counter_store.rs, failover_router.rs, error.rs}` | Rust (`#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]`) | Hardened-only BIP-32 `HMAC-SHA512`, BIP-360 v0.13.0 `TapLeaf`/`TapBranch`/control-block codec, orthogonality enforcement (`>= 2` assumptions, `m >= 1`), `fsync+rename` + `HMAC-SHA256` WAL tainting & stateless fallback, `S1` drain validation |
| **C-FFI Verifier Boundary** | `crates/bitagile-ffi/src/lib.rs`, `inquisition/include/bitagile_ffi.h` | Rust (`unsafe` FFI slice boundary only) + C header | `catch_unwind` on every `extern "C"` symbol, pointer non-null/alignment/`<= 65,536 B` checks prior to slice creation, `subtle::ConstantTimeEq`, zero panics/leaks, integer-only `VCU` parity |
| **Inquisition `29.x` Consensus Integration** | `inquisition/include/bitagile_consensus.h`, `inquisition/patches/{0001-bip360-p2mr-v0.13-heretical.patch, 0002-bitagile-ffi-lifecycle-vcu.patch, 0003-bitagile-signet-runtime-params.patch}` | C++20 | BIP-360 v0.13.0 script execution & sighash init, `OP_CHECKAGILESIG` stack limits (`16,384 B` scoped to agile Witness v2 leaves), height-scheduled & canary `S2` fast-track, `OnDisconnectBlock` reorg unwind, `80,000 VCU` block cap |
| **Normative Specs & Lifecycle BIP Draft** | `docs/specs/{00, 01, 02, 04}*.md`, `docs/bips/bip-suite-lifecycle.mediawiki` | Specification | Spec-to-code conformance, consensus-split edge cases, confiscation vectors outside Spec 02 §3.4, `VCU` calibration model |

### 2.2 Explicitly Out of Scope

- **`research/stark-spike/**` and `docs/specs/03-stark-crypto-vm.md`**: Excluded from BitAgile v1 consensus per [`ADR 0001`](../adr/0001-stark-verifier-architecture.md) (`0xc6` is unassigned and rejected).
- **`tools/exposure-*` and `site/dashboard/**`**: Offline public-chain UTXO analytics pipeline and static HTML dashboard (non-consensus, handles zero private keys).
- **Third-party upstream cryptographic internals** (`secp256k1` C library, `sha2`, `sha3`), *except* for verifying that BitAgile invokes the audited `fips204` (`0.4.6`) and `fips205` (`0.4.1`) APIs safely without nonce/seed misuse, truncation, or panic paths.

## 3. Priority Review Questions for Auditors

1. **`RQ-1` (`BIP-AgileHD` Key Isolation)**: Can compromise of any subset of derived classical (`0xc0`) private scalars and public keys leak information about sibling `0xc2` (`ML-DSA-44`) or `0xc4` (`SLH-DSA-SHA2-128s`) seeds, or about other `address_index'` nodes?
2. **`RQ-2` (Standardized PQC Keygen Fidelity)**: Does `SHAKE256("BitAgile-KeyGen-v1" || suite_id || alg_tag || leaf_entropy_32)` feed `ML-DSA.KeyGen_internal(ξ)` (`32 B`) and `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` (`3 × 16 B`) in exact conformance with FIPS 204 and FIPS 205, with zero bias or cross-platform endianness sensitivity?
3. **`RQ-3` (BIP-360 v0.13.0 Merkle & Control-Block Malleability)**: Are there any third-party witness or control-block malleability vectors, depth-0 (`m = 0`) vs. depth-`>= 1` discrepancies, or parity-bit (`c[0] & 1 == 1`) bypasses between `p2mr_tree.rs`, `bitagile-ffi`, and `0001-bip360-p2mr-v0.13-heretical.patch`?
4. **`RQ-4` (C-FFI Memory & Panic Safety)**: Can any combination of C/C++ inputs (null pointers, unaligned structs, `0`-length or `> 65,536`-byte slices, malformed UTF-8/ASN.1-like garbage, integer overflow in `total_vcu`) trigger undefined behavior, unbounded heap allocation, memory leaks, or unwinding across `extern "C"` in `crates/bitagile-ffi/src/lib.rs`?
5. **`RQ-5` (WAL Counter Anti-Rollback & Crash Consistency)**: Under power loss, partial writes, file truncation, stale snapshot restoration, or concurrent local process access, can `AtomicCounterStore` ever lease the same counter index twice without triggering `CounterRollbackDetected` and falling back to stateless `SLH-DSA-SHA2-128s`?
6. **`RQ-6` (`S1` Drain-Only Output Rule Completeness)**: Can a transaction spending an `S1` input smuggle value out of Witness v2 `P2MR`—for example via fee-sniping miner collusion, zero-value outputs, `OP_RETURN` payloads, unknown Witness v3+ versions, or multi-input mixed `S0 + S1` transactions?
7. **`RQ-7` (Canary Fast-Track & Reorg Determinism)**: In `LifecycleScheduleTable` (`bitagile_consensus.h` & `0003` patch), can competing forks with different canary trigger heights (`H_break`) or multiple canary spends across blocks cause state divergence after `DisconnectBlock` / `ConnectBlock` sequences?
8. **`RQ-8` (2D `WU` + `80,000 VCU` Block Validation Bounds)**: Are there worst-case script or witness constructions (e.g., failing signatures after expensive hashing, multi-input `S1` surcharge overflow, or `SLH-DSA-SHA2-128s` CPU cost on baseline `x86_64` servers) that exceed the target `400 ms` single-core block validation ceiling?
9. **`RQ-9` (Tapleaf `0xc2` vs. `(0xc8, 0xca)` Isolation)**: Does scoping agile leaf execution to `witversion == 2` plus `-bitagileleafprofile=bip441compat` `(0xc8, 0xca)` completely eliminate interaction with Taproot Witness v1 (`P2TR`) and BIP-440/441 (`0xc2`)?
10. **`RQ-10` (Secret Zeroization & Side Channels)**: Are intermediate secret buffers (`BIP-39` 64-byte seed, `HMAC-SHA512` `I_L`, `SHAKE256` streams, expanded signing keys) reliably zeroized on drop across both success and `Err` return paths?

## 4. Reproducible Build and Verification Harness for Reviewers

Auditors can build and run every unit test, NIST ACVP KAT, official BIP-360 v0.13.0 vector suite, Signet three-break vector suite, and C++20 `AddressSanitizer + UndefinedBehaviorSanitizer` consensus harness offline after prefetching locked Cargo dependencies:

```bash
# 1. Prefetch locked crates once, then run all checks strictly offline:
cargo fetch --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
cargo test --workspace --locked --offline

# 2. Run C++20 AddressSanitizer + UndefinedBehaviorSanitizer consensus & FFI harness:
bash inquisition/scripts/verify_asan_ubsan.sh

# 3. Run 4-epoch three-break chaos rehearsal & verify cross-implementation JSON vectors:
python3 tests/sim_algo_compromise.py --mode local-harness --iterations 100
python3 -m unittest tests/test_sim_algo_compromise.py -v
```

## 5. Severity Classification, Remediation, and Publication Policy

| Severity | Definition | Example |
| :--- | :--- | :--- |
| **Critical** | Consensus split between honest nodes, unauthorized fund theft/forgery, confiscation outside Spec 02 §3.4, or remote memory corruption / panic unwind across `bitagile-ffi` | Forging a `P2MR` spend, diverging `S2` canary height after reorg, or C-FFI out-of-bounds read/write |
| **High** | Node crash/hang (`> 1 s` single-block validation DoS under `80,000 VCU` cap), `S1` drain-only bypass to legacy scripts, or undetected stateful counter reuse on stale backup restore | Bypassing `InvalidS1DrainOutput` or `CounterRollbackDetected` |
| **Medium** | Sub-optimal policy validation, side-channel leakage requiring local co-tenancy, non-consensus mempool pinning, or spec/implementation ambiguity | Timing leak in local wallet signing or mempool relay oscillation around canary grace boundary |
| **Low / Informational** | Defense-in-depth hardening, documentation clarity, or non-exploitable code hygiene | Extra zeroization annotations or tightened error variants |

### Public Transparency Commitment (`docs/credibility-plan.md` §2 & §4 M5)

1. Every finding—regardless of severity—will receive a tracked remediation commit with a regression test and DCO sign-off.
2. Once fixes are verified by the reviewing team, the **complete, unredacted external security review report** will be published in `docs/security/reports/` prior to announcing the Milestone **M5** public bug bounty.
