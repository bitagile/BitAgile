# Bitcoin Inquisition `29.x` Deployments: BIP-360 (`P2MR` v0.13.0), BitAgile Consensus Layer & Signet Packaging

This directory contains the Sprint 3′ and Sprint 4′A deployment artifacts targeting Bitcoin Inquisition `29.x` (`v29.4-inq`, base commit `3db09a1b5821b049af295091055c39e0f80846c7`):

1. **Part `(a)` — Pure C++20 BIP-360 (`P2MR` v0.13.0) Heretical Deployment**
   - Patch: `patches/0001-bip360-p2mr-v0.13-heretical.patch`
   - BINANA definition: `binana/p2mr.json` (`BIN-2024-0360-000`, `DEPLOYMENT_P2MR`, `SCRIPT_VERIFY_P2MR`, `SCRIPT_VERIFY_DISCOURAGE_P2MR`)
   - Zero Rust or BitAgile dependencies. Implements BIP-360 v0.13.0 (`bitcoin/bips@c1adae92e056679a24d0849d46a9909e5f3cbf93`), executing leaf scripts at all valid depths `0 <= m <= 128` under `SigVersion::TAPSCRIPT`.
   - **Upstream PR policy**: Prepared for project-owner review; opening any upstream PR on `bitcoin-inquisition/bitcoin` is strictly reserved for the project owner.

2. **Part `(b)` — BitAgile Post-Quantum Leaves, `S0/S1/S2` Lifecycle, `S1` Drain Rule & `80,000 VCU` Cap**
   - Patch: `patches/0002-bitagile-ffi-lifecycle-vcu.patch` (stacked cleanly on `0001`)
   - BINANA definition: `binana/bitagile.json` (`BIN-2026-0361-000`, `DEPLOYMENT_BITAGILE`, `SCRIPT_VERIFY_BITAGILE`, `SCRIPT_VERIFY_DISCOURAGE_BITAGILE`)
   - C/C++20 headers: `include/bitagile_ffi.h` and `include/bitagile_consensus.h`
   - CMake integration: `cmake/bitagile_rust.cmake` linking `crates/bitagile-ffi` (`libbitagile_verify.a`) into `bitcoin_consensus` with **zero second cryptographic implementation**.

3. **Sprint 4′A — Runtime Signet Lifecycle Flags, Canary Fast-Track, `getbitagileinfo` RPC & `Dockerfile.signet`**
   - Patch: `patches/0003-bitagile-signet-runtime-params.patch` (stacked cleanly on `0002`)
   - Container & manifest tooling: `docker/Dockerfile.signet` and `scripts/build_signet_node.sh`
   - Runtime configuration flags:
     - `-bitagilelifecycle=<suite>:<s1_height>:<s2_height>` (`<suite>` in `{classical, lattice, hash}`, `-1` = unscheduled)
     - `-bitagileleafprofile=default|legacy_v030|bip441compat` (`(0xc8, 0xca)` canonical Spec 01 v0.3.1 default / `bip441compat` alias vs `legacy_v030` `(0xc2, 0xc4)` transition profile)
     - `-bitagiles1surcharge=<vcu>` (`0..=1000` per-input `S1` VCU surcharge)
     - `-bitagilecanary=<suite>:<64_hex_pk_commit>:<grace_blocks>` (on-chain canary fast-track to `S2` after `grace_blocks`, with reorg rollback on `DisconnectBlock`)
   - Read-only telemetry RPC: `getbitagileinfo`

## Directory Layout

```text
inquisition/
├── README.md
├── binana/
│   ├── p2mr.json                                    # Part (a) BIN-2024-0360-000 Heretical Deployment
│   └── bitagile.json                                # Part (b) BIN-2026-0361-000 Heretical Deployment
├── cmake/
│   └── bitagile_rust.cmake                          # Links libbitagile_verify.a into bitcoin_consensus
├── docker/
│   └── Dockerfile.signet                            # Reproducible multi-stage Signet node image + SHA256SUMS
├── include/
│   ├── bitagile_ffi.h                               # extern "C" ABI matching crates/bitagile-ffi
│   └── bitagile_consensus.h                         # C++20 Witness v2, S1 Drain, 80k VCU & runtime schedule table
├── patches/
│   ├── 0001-bip360-p2mr-v0.13-heretical.patch       # Upstream-ready pure C++20 BIP-360 v0.13.0 patch
│   ├── 0002-bitagile-ffi-lifecycle-vcu.patch        # Stacked BitAgile FFI + S0/S1/S2 + VCU patch
│   └── 0003-bitagile-signet-runtime-params.patch    # Runtime Signet height/canary schedules + getbitagileinfo RPC
├── scripts/
│   ├── build_signet_node.sh                         # Patch-chain & artifact SHA-256 manifest / Docker builder
│   └── verify_asan_ubsan.sh                         # End-to-end ASan + UBSan + patch + vector gate (Suites 1-6)
└── tests/
    └── inquisition_consensus_asan_test.cpp          # C++20 sanitizer test suite (39 BIP-360 vectors + Signet drills)
```

## Verification Gates

```bash
bash inquisition/scripts/verify_asan_ubsan.sh
bash inquisition/scripts/build_signet_node.sh --check-only
```
