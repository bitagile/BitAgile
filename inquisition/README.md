# Bitcoin Inquisition `29.x` Deployments: BIP-360 (`P2MR` v0.13.0) & BitAgile Consensus Layer

This directory contains the two-layer Sprint 3′ deployment artifacts targeting Bitcoin Inquisition `29.x` (`v29.4-inq`, base commit `3db09a1b5821b049af295091055c39e0f80846c7`):

1. **Part `(a)` — Pure C++20 BIP-360 (`P2MR` v0.13.0) Heretical Deployment**
   - Patch: `patches/0001-bip360-p2mr-v0.13-heretical.patch`
   - BINANA definition: `binana/p2mr.json` (`BIN-2024-0360-000`, `DEPLOYMENT_P2MR`, `SCRIPT_VERIFY_P2MR`, `SCRIPT_VERIFY_DISCOURAGE_P2MR`)
   - Zero Rust or BitAgile dependencies. Implements BIP-360 v0.13.0 (`bitcoin/bips@c1adae92e056679a24d0849d46a9909e5f3cbf93`), executing leaf scripts at all valid depths `0 <= m <= 128` under `SigVersion::TAPSCRIPT`, initializing BIP-341/342 SHA-256 sighash midstates for 34-byte Witness v2 (`OP_2 OP_PUSHBYTES_32 <32-byte Merkle root>`) prevouts, and enforcing Witness v2 standardness in `IsWitnessStandard()`.
   - **Upstream PR policy**: Prepared for project-owner review; opening any upstream PR on `bitcoin-inquisition/bitcoin` is strictly reserved for the project owner.

2. **Part `(b)` — BitAgile Post-Quantum Leaves, `S0/S1/S2` Lifecycle, `S1` Drain Rule & `80,000 VCU` Cap**
   - Patch: `patches/0002-bitagile-ffi-lifecycle-vcu.patch` (stacked cleanly on `0001`)
   - BINANA definition: `binana/bitagile.json` (`BIN-2026-0361-000`, `DEPLOYMENT_BITAGILE`, `SCRIPT_VERIFY_BITAGILE`, `SCRIPT_VERIFY_DISCOURAGE_BITAGILE`)
   - C/C++20 headers: `include/bitagile_ffi.h` and `include/bitagile_consensus.h`
   - CMake integration: `cmake/bitagile_rust.cmake` linking `crates/bitagile-ffi` (`libbitagile_verify.a`) into `bitcoin_consensus` with **zero second cryptographic implementation**.
   - Supports both standalone Spec 01 v0.3.0 leaf versions `(0xc2, 0xc4)` (`BITAGILE_LEAF_PROFILE_DEFAULT`) and collision-free `(0xc8, 0xca)` (`BITAGILE_LEAF_PROFILE_BIP441_COMPAT`) for co-deployment alongside BIP-440/441 Tapleaf `0xc2`.

## Directory Layout

```text
inquisition/
├── README.md
├── binana/
│   ├── p2mr.json                                 # Part (a) BIN-2024-0360-000 Heretical Deployment
│   └── bitagile.json                             # Part (b) BIN-2026-0361-000 Heretical Deployment
├── cmake/
│   └── bitagile_rust.cmake                       # Links libbitagile_verify.a into bitcoin_consensus
├── include/
│   ├── bitagile_ffi.h                            # extern "C" ABI matching crates/bitagile-ffi
│   └── bitagile_consensus.h                      # C++20 Witness v2, S1 Drain & 80,000 VCU evaluator
├── patches/
│   ├── 0001-bip360-p2mr-v0.13-heretical.patch    # Upstream-ready pure C++20 BIP-360 v0.13.0 patch
│   └── 0002-bitagile-ffi-lifecycle-vcu.patch     # Stacked BitAgile FFI + S0/S1/S2 + VCU patch
├── scripts/
│   └── verify_asan_ubsan.sh                      # End-to-end ASan + UBSan + patch + vector gate
└── tests/
    └── inquisition_consensus_asan_test.cpp       # C++20 sanitizer test suite (38 BIP-360 vectors + Signet drill)
```

## Running the AddressSanitizer + UndefinedBehaviorSanitizer Gate

From the repository root:

```bash
bash inquisition/scripts/verify_asan_ubsan.sh
```

This builds `libbitagile_verify.a` offline from the locked workspace, exports deterministic FIPS 204 (`ML-DSA-44`), FIPS 205 (`SLH-DSA-SHA2-128s`), and BIP-340 (`Schnorr`) signed spend witnesses, verifies `git apply --check` and `src/binana.py` code generation against Inquisition `29.x` (`3db09a1`) when `INQUISITION_DIR` is present, and executes all five C++20 sanitizer suites under `-fsanitize=address,undefined -Wall -Wextra -Werror`.

## Applying onto a Full Bitcoin Inquisition `29.x` Checkout

```bash
git clone --branch 29.x https://github.com/bitcoin-inquisition/bitcoin.git bitcoin-inquisition
cd bitcoin-inquisition
git checkout 3db09a1b5821b049af295091055c39e0f80846c7

# Part (a): pure BIP-360 v0.13.0 (upstream review branch)
git checkout -b feat/bip360-p2mr-v0.13
git am /path/to/BitAgile/inquisition/patches/0001-bip360-p2mr-v0.13-heretical.patch

# Part (b): BitAgile Signet branch stacked on Part (a)
git checkout -b feat/bitagile-signet
git am /path/to/BitAgile/inquisition/patches/0002-bitagile-ffi-lifecycle-vcu.patch

cmake -B build \
  -DBITAGILE_WORKSPACE_ROOT=/path/to/BitAgile \
  -DBUILD_GUI=OFF
cmake --build build -j8
```
