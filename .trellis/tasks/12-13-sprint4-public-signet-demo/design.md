# Technical Design: Sprint 4′ — Public Signet Chaos Rehearsal & Reproducible Evidence Stack

## End-to-End Architecture

```text
crates/agile-primitives + crates/agile-p2mr-wallet (src/bin/bitagile-demo-cli.rs)
          │
          ├──► crates/bitagile-ffi (libbitagile_verify.a, recorded SHA-256)
          │           │
          │           ▼
          │    inquisition/patches/{0001, 0002, 0003} + Dockerfile.signet (s4a)
          │           │
          ▼           ▼
   tests/sim_algo_compromise.py (--mode local-signet | public-signet) (s4b)
          │
          ├──► results/sprint4_chaos_benchmark.{md,csv,json}
          ├──► inquisition/deploy/* + scripts/reproduce_signet_demo.sh (s4c)
          └──► tests/vectors/signet_three_break_repro.json + docs/outreach/* (s4d)
```

## Disjoint Module Boundaries for Parallel Execution

To enable conflict-free parallel execution between `s4a` and `s4b`:

- **`s4a` owns `inquisition/**`** (specifically `inquisition/patches/0003-bitagile-signet-runtime-params.patch`, `inquisition/docker/Dockerfile.signet`, `inquisition/scripts/build_signet_node.sh`, and updates to `inquisition/include/bitagile_consensus.h` & `inquisition/tests/`).
- **`s4b` owns `crates/agile-p2mr-wallet/**`, `tests/sim_algo_compromise.py`, and `results/**`** (`crates/agile-p2mr-wallet/src/bin/bitagile-demo-cli.rs` emits deterministic JSON/hex transactions and witness packages via stdout, decoupling Python orchestration from internal Rust crate structures).
- **`s4c` owns `inquisition/deploy/**`, `docker-compose.signet-repro.yml`, and `scripts/reproduce_signet_demo.sh`**.
- **`s4d` owns `tests/vectors/signet_three_break_repro.json` and `docs/outreach/**`**.

## Consensus Lifecycle Parameterization on Signet (`s4a`)

Rather than hardcoding static `S0` states in `ConnectBlock` and `VerifyWitnessProgram`, `0003-bitagile-signet-runtime-params.patch` introduces height-indexed and canary-reactive `SuiteLifecycleSchedule` resolution:

1. **CLI / `bitcoin.conf` Flags**:
   - `-bitagilelifecycle=<suite>:<s1_height>:<s2_height>` where `<suite>` is `classical` (`0xc0`), `lattice` (`0xc2`/`0xc8`), or `hash` (`0xc4`/`0xca`).
   - `-bitagileleafprofile=default|bip441compat` selecting `(0xc2, 0xc4)` or `(0xc8, 0xca)`.
   - `-bitagiles1surcharge=<u32>` setting optional `S1` VCU surcharge (default `0` or `5` on Signet).
   - `-bitagilecanary=<suite>:<32B_pk_commit_hex>:<grace_blocks>` enabling objective on-chain canary fast-track to `S2` after `grace_blocks` once a valid `OP_CHECKAGILESIG` / Schnorr witness solving the pre-committed canary output confirms in a block.
2. **Inspection RPC (`getbitagileinfo`)**:
   - Returns active `height`, `leaf_profile`, per-suite `{state, s1_height, s2_height, canary_triggered_height}`, `max_block_vcu` (`80,000`), and embedded `bitagile_abi_version` (`1`) so `sim_algo_compromise.py` and external explorers query consensus state directly over JSON-RPC.

## Chaos Rehearsal & Benchmark Methodology (`s4b`)

`tests/sim_algo_compromise.py` drives 4 deterministic block-height epochs on a custom-challenge Signet chain:

- **Pre-funding**: Mines initial Signet coinbase maturity (`101` blocks), funds four identical 3-leaf `tb1z...` outputs (`UTXO_A`, `UTXO_B`, `UTXO_C`, `UTXO_D` all sharing the **exact same `tb1z...` address** derived from `m/360'/1'/0'/suite_family'/0'/0'`) plus control legacy `P2WPKH` and `P2PK` outputs.
- **Epoch 1 (`h < H_s1`, all `S0`)**: Spends `UTXO_A` via depth-1 `0xc0` Schnorr (`131 B` witness, `10 VCU`).
- **Epoch 2 (`H_s1 <= h < H_s2`, `0xc0 = S1`)**: Attempts an `S1` spend to `P2WPKH` and `P2TR` (asserting both mempool `testmempoolaccept` and raw block submission `submitblock` reject with `InvalidS1DrainOutput`), then mines a valid `S1` drain transaction paying into a self-healing 2-leaf (`0xc2 + 0xc4`) `P2MR` output.
- **Epoch 3 (`H_s2 <= h < H_canary_s2`, `0xc0 = S2`)**: Asserts bare `0xc0` and legacy `P2PK` spends fail with `SuiteDisabled`; spends `UTXO_B` (still sitting at the **original unchanged `tb1z...` address**) via its depth-2 `0xc2` `ML-DSA-44` leaf (`3,833 B` witness, `15 VCU`).
- **Epoch 4 (`h >= H_canary_s2`, `0xc0 = S2`, `0xc2 = S2` via Canary Fast-Track)**: Broadcasts the pre-generated lattice canary break transaction, mines `canary_grace_blocks`, confirms `getbitagileinfo` reports `lattice: S2`, asserts `0xc2` spends now fail with `SuiteDisabled`, simulates stateful counter WAL rollback fallback to stateless `0xc4`, spends `UTXO_C` (still at the **original unchanged `tb1z...` address**) via its depth-2 `0xc4` `SLH-DSA-SHA2-128s` leaf (`7,989 B` witness, `60 VCU`), and submits an over-budget block (`> 80,000 VCU`) asserting `bad-blk-vcu` rejection.
