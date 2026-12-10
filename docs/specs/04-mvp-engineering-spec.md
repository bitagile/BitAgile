# Spec 04: Phase 1 MVP Engineering Modules, Interface Contracts, and Acceptance Tests

- **Status**: Draft v0.2.0
- **Updated**: 2026-12-09
- **Depends on**: `Spec 00`, `Spec 01`, `Spec 02`, `Spec 03`
- **Target timeline**: 12 weeks (4 sprints of two to three weeks each). This assumes a funded team of 3–4 engineers. For a solo developer, the sprints describe a phase ordering, not a schedule.

## 1. MVP scope and non-goals

> **Roadmap Revision 1 (2026-12-09):** The phase plan, the Sprint 3 venue, and the adoption components are defined in [`docs/roadmap.md`](../roadmap.md), which takes precedence over §1.1 item 4 and §4 where they differ.

### 1.1 In scope
1. **Rust cryptographic-agility workspace (`crates/*`)**: a complete implementation of `BIP-AgileHD` single-seed orthogonal key derivation, the Witness v2 `P2MR` default tree (Spec 01 §3.3), persistent anti-rollback counter locks, and a `FailoverSelector` that switches paths according to `S0/S1/S2` state.
2. **Integration of three real, orthogonal cryptographic backends**:
   - `0xc0`: `secp256k1` Schnorr (via the `secp256k1` crate)
   - `0xc2`: lattice `ML-DSA-44` (FIPS 204), via an audited pure-Rust implementation.
   - `0xc4`: `SLH-DSA-SHA2-128s` (FIPS 205, stateless).
   - **Deferred** (project-owner decision, 2026-12-09): `FN-DSA-512` (FIPS 206 is a draft) and SHRINCS/SHRIMPS (the BIP is a draft). Their `alg_tag` values stay reserved. The anti-rollback counter store is built generically and tested with a test-only mock stateful signer.
3. **STARK virtualization prototype (`crates/stark-crypto-vm`)**: a fixed `BA-STARK-v1` verifier kernel built on `Plonky3`, following the architecture chosen in Phase 1 (Spec 03 §2.3). It demonstrates that a new hash or lattice signature circuit, not hard-coded in the verifier, can be added off-chain without changing the verifier, and it produces cross-input aggregation benchmarks for 1 to 32 inputs. This is the post-activation property of Spec 03 §1: the activation soft fork itself is still required.
4. **Bitcoin Inquisition (signet) integration and public chaos drill** (Roadmap R1, Sprint 3′/4′). First, port BIP-360 to Bitcoin Inquisition as an upstream contribution. Then deploy the BitAgile leaf versions and the `S0/S1/S2` rules as an Inquisition-style deployment, using the C-FFI static library. Finally, on a public signet, three consecutive simulated cryptographic breaks must each trigger automatic failover, and third parties must be able to reproduce this from published steps. The lifecycle transitions are consensus-rule changes driven by deployment parameters, which stand in for version bits or the canary fast-track (Spec 02 §2.3). The earlier private-regtest patch (`bitcoin-core-hook/`, < 600 lines) is superseded.
5. **Adoption components** (Roadmap R1 §2): a plain-BIP-360 profile for the wallet SDK with BIP-360 conformance vectors, a standalone Suite Lifecycle BIP draft, and an exposure-scanner CLI.

### 1.2 Out of scope (deferred to Phase 2)
- P2P mempool relay extensions for block-level recursive folding of proofs across transactions by miners.
- Firmware ports to embedded MCU hardware wallets such as Ledger / Jade.
- Post-quantum non-interactive threshold signatures inside Lightning (BOLT) channels.

## 2. Repository module layout

```text
BitAgile/
├── Cargo.toml                        # Rust workspace root (Edition 2021/2024, resolver = "2")
├── docs/specs/                       # Core specs 00 ~ 04
├── crates/
│   ├── agile-primitives/             # Primitive layer: traits, error types, EC / lattice / hash backends
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── suite.rs              # AgileCryptoSuite trait and HardnessAssumption enum
│   │       ├── schnorr_secp.rs       # 0xc0 implementation
│   │       ├── lattice_pqc.rs        # 0xc2 FN-DSA-512 / ML-DSA-44 implementation
│   │       └── hash_shrimps.rs       # 0xc4 stateful hash signatures + SLH-DSA stateless fallback
│   ├── agile-p2mr-wallet/            # Wallet and routing layer: BIP-AgileHD, P2MR trees, state locks, failover
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── hd_derivation.rs      # All-hardened paths + domain-separated 32-byte seed + standardized seed-based keygen
│   │       ├── p2mr_tree.rs          # BIP-360 TapLeaf/TapBranch Merkle tree and compact control block codec
│   │       ├── counter_store.rs      # Write-ahead log (WAL) anti-rollback monotonic counter store
│   │       └── failover_router.rs    # S0/S1/S2-aware path selector and S1 self-healing change builder
│   ├── stark-crypto-vm/              # Virtualization layer: Plonky3 fixed verifier kernel and pluggable AIR circuits
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── verifier_kernel.rs    # BA-STARK-v1 verifier: no floating point, 4 MB memory cap (target)
│   │       ├── air_plugin.rs         # Algorithm-as-AIR circuit registration and vk_hash computation
│   │       └── cisa_aggregator.rs    # 1..32 cross-input batch proof generator
│   └── bitagile-ffi/                 # C-FFI boundary: builds libbitagile_verify.a for the C++ node
│       └── src/lib.rs                # extern "C" verification API, catch_unwind, no panics across FFI
├── inquisition/                      # Roadmap R1: Bitcoin Inquisition patches (replaces bitcoin-core-hook/)
│   ├── bitagile_verify_patch.diff    # Minimal patch to Bitcoin Core interpreter.cpp
│   └── include/bitagile_ffi.h        # C++ header declarations
└── tests/
    ├── vectors/                      # Cross-language deterministic JSON test vectors (keygen, Merkle roots, circuit-breaker decisions)
    └── sim_algo_compromise.py        # End-to-end "three algorithm breaks" chaos regression and benchmark script
```

## 3. Core interface contracts and security coding rules

### 3.1 Rust core abstractions
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardnessAssumption {
    EllipticCurveDlp,
    StructuredLattice,
    SymmetricHashOnly,
    StarkVirtualized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SuiteLifecycleState {
    ActiveS0,
    IsolatedS1,
    DisabledS2,
}

#[derive(Debug, thiserror::Error)]
pub enum AgileError {
    #[error("cryptographic suite {0:#04x} is disabled (S2 circuit breaker tripped)")]
    SuiteDisabled(u8),
    #[error("S1 isolated spend requires all outputs to target upgraded P2MR scripts")]
    InvalidS1DrainOutput,
    #[error("stateful hash counter rollback or corrupted generation lock detected")]
    CounterRollbackDetected,
    #[error("orthogonality violation: P2MR tree requires >= 2 distinct hardness assumptions")]
    InsufficientOrthogonality,
    #[error("witness or STARK proof verification failed")]
    VerificationFailed,
}
```

### 3.2 C-FFI consensus safety contract (`bitagile-ffi`)
Every interface exposed to the C++ consensus validator MUST follow these six rules:
1. **`catch_unwind` everywhere**: the body of every `#[no_mangle] pub extern "C"` function MUST be wrapped in `std::panic::catch_unwind`. Any panic is caught and returns error code `-1`. **Unwinding across the FFI boundary (undefined behavior) is forbidden.**
2. **No untrusted preallocation**: for incoming raw pointers `(ptr, len)`, check non-null and the protocol hard limit (e.g. `len <= 65536`) before building a read-only slice `&[u8]`.
3. **Constant-time comparison**: public-key commitment and Merkle-root comparisons use `subtle::ConstantTimeEq`.
4. **Platform-independent integer-only verification**: CI builds and runs the test vectors on both `x86_64` and `aarch64`. Verification results and consumed `VCU` counts MUST be identical across both.
5. **Orthogonality check at construction**: `P2mrTreeBuilder::build()` checks the number of distinct `HardnessAssumption` values across all leaves. If fewer than 2 distinct orthogonal assumptions remain after deduplication, it returns `Err(AgileError::InsufficientOrthogonality)`. The only bypass is `build_unchecked`, which is restricted to unit tests. `HardnessAssumption::StarkVirtualized` is **not** counted as a distinct assumption. Per Spec 00 I2, a `0xc6` leaf contributes the hardness assumption of the signature scheme its AIR verifies. The AIR plugin declares that assumption, and the builder counts it instead. Whether to keep or remove the `StarkVirtualized` variant is deferred to the Phase 1 verifier-architecture ADR. Sprint 1 builds no `0xc6` leaves.
6. **Reproducible builds**: `libbitagile_verify.a`, every zkVM guest, and every AIR/circuit artifact MUST build bit for bit identically from a pinned commit, committed lockfiles, and a pinned container image, as Spec 03 §5 rule 4 requires. CI builds them on two platforms (`x86_64` Linux and `aarch64` macOS) and fails if the artifact hashes or the resulting `air_vk_hash` / image IDs differ. Every benchmark, test vector, and receipt records the image ID or `air_vk_hash` it was produced against.

## 4. Sprint plan and acceptance gates

> **Superseded in part by [`docs/roadmap.md`](../roadmap.md) (Revision 1).** The Sprint 1 and Sprint 2 gates below still apply, with Sprint 1 narrowed per §1.1. Sprint 3 and Sprint 4 are replaced by Sprint 3′ (Inquisition) and Sprint 4′ (public signet demo) in the roadmap. Their gates below are kept for history only.

| Sprint | Modules | Automated acceptance gates (pass/fail) |
| :--- | :--- | :--- |
| **Sprint 1 (W1–W3)**<br>Primitives and multi-leaf wallet core | `agile-primitives`<br>`agile-p2mr-wallet` | Built against the corrected Spec 01 (v0.2.0): BIP-360 `TapLeaf` / `TapBranch` tagged hashes, control-block parity bit = 1, and standardized seed-based keygen (ML-DSA `KeyGen_internal(ξ)`, SLH-DSA seed inputs). FN-DSA and SHRIMPS deferred.<br>1. For the same BIP-39 test mnemonic, 1,000 consecutive runs produce byte-identical `bc1z...` addresses and byte-identical key pairs for all three orthogonal suites;<br>2. In a simulated counter-file rollback attack on the test-only mock stateful signer, the wallet triggers `CounterRollbackDetected` in 100% of cases and falls back to the stateless `0xc4` SLH-DSA spend path;<br>3. A tree that violates the two-orthogonal-assumption rule is rejected at construction. |
| **Sprint 2 (W4–W7)**<br>`STARK Crypto-VM` fixed verifier kernel | `stark-crypto-vm` | Starts only after a "go" from the Phase 1 STARK feasibility spike, using the verifier architecture decided there (Spec 03 §2.3). All numeric targets below are subject to the Phase 1 STARK feasibility spike (go/no-go).<br>1. Without changing a single line of `verifier_kernel.rs`, add a second custom signature AIR plugin whose proofs pass the same kernel (flipping any single bit is rejected in 100% of cases);<br>2. Target: measured peak memory per proof `<= 4 MB`, and single verification `<= 5 ms` on one Apple Silicon / x86 core;<br>3. Target: 16-input aggregation reduces total witness bytes by `>= 60%` compared with unaggregated individual proofs. |
| **Sprint 3 (W8–W10)**<br>C-FFI and Regtest circuit-breaker integration | `bitagile-ffi`<br>`bitcoin-core-hook` | 1. `cargo test`, AddressSanitizer, and UndefinedBehaviorSanitizer report zero warnings and zero leaks at the FFI boundary;<br>2. The Regtest node enforces `S1` drain-only isolation: a transaction that sends change from an `S1` input back to a legacy `P2WPKH` is rejected at the consensus layer with `InvalidS1DrainOutput`, while one that pays into a new `P2MR` output is mined. |
| **Sprint 4 (W11–W12)**<br>Chaos drills and benchmark report | `tests/sim_algo_compromise.py` | 1. The script injects three consecutive algorithm breaks (`0xc0` moves to `S1` → `0xc0` moves to `S2` → emergency `S2` for the `0xc2` lattice suite, with failover to the `0xc4` hash leaf and a new `0xc6` circuit leaf). The test account moves 100% of its funds safely with no change to its receive address;<br>2. The script exports a complete Markdown/CSV benchmark report with witness sizes, block TPS estimates, and `VCU` / timing curves. |
