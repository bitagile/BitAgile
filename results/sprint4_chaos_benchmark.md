# Sprint 4′ Chaos Rehearsal & 2D Block-Capacity Benchmark Report

## 1. Provenance & Invariant Summary

- **Protocol Spec Version**: `0.3.1` (`0xc6` excluded per ADR 0001)
- **Git Commit**: `ccdb769612c51bdfcc4bdbf26e51915fe0c83c60`
- **`libbitagile_verify.a` SHA-256**: `3f3d07ef1a7e71129393786d35faea09f0b8e5dd9a415a9f1b6e15999ba7fd61`
- **Execution Mode**: `local-harness` (`100` timed verification iterations/suite)
- **Default v0.3.1 Signet Receive Address (`(0xc0, 0xc8, 0xca)`)**: `tb1zuvlxrz8mvujdvw7fnhs5x5akp43wrxkhjx3v4qugseratj3d4zwsznm7j5`
- **Legacy v0.3.0 Signet Receive Address (`(0xc0, 0xc2, 0xc4)`)**: `tb1zxym66m4pgrtx25qry9450raff53k9gtmmj22trugf8c2r2fshdsqmdtn0f`
- **Zero-Address-Change Survival Across All 3 Breaks**: `True` (`100%` funds recovered)

## 2. Four-Epoch Failover & 2D (`4 MWU` vs `80,000 VCU`) Throughput Table

| Profile | Epoch | Suite (`alg_tag`) | State | Witness (B) | Tx Size (vB / WU) | VCU | Max Tx/Blk (WU / VCU) | Bottleneck | Max TPS | Verify Median / P95 (µs) |
| :--- | :---: | :---: | :---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: |
| `default` | 1 | `0xc0` (`0x00`) | `S0` | 137 | 117 / 465 | 10 | 8600 / 8000 | `VCU` | 13.33 | 54.42 / 69.69 |
| `default` | 2 | `0xc0` (`0x00`) | `S1` | 137 | 158 / 629 | 10 | 6357 / 8000 | `WU` | 10.60 | 54.42 / 69.69 |
| `default` | 3 | `0xc8` (`0x03`) | `S0` | 3844 | 1055 / 4220 | 15 | 947 / 5333 | `WU` | 1.58 | 199.54 / 216.50 |
| `default` | 4 | `0xca` (`0x12`) | `S0` | 7998 | 2094 / 8374 | 60 | 477 / 1333 | `WU` | 0.80 | 1774.14 / 25299.44 |
| `legacy_v030` | 1 | `0xc0` (`0x00`) | `S0` | 137 | 117 / 465 | 10 | 8600 / 8000 | `VCU` | 13.33 | 54.42 / 69.69 |
| `legacy_v030` | 2 | `0xc0` (`0x00`) | `S1` | 137 | 158 / 629 | 10 | 6357 / 8000 | `WU` | 10.60 | 54.42 / 69.69 |
| `legacy_v030` | 3 | `0xc2` (`0x03`) | `S0` | 3844 | 1055 / 4220 | 15 | 947 / 5333 | `WU` | 1.58 | 199.54 / 216.50 |
| `legacy_v030` | 4 | `0xc4` (`0x12`) | `S0` | 7998 | 2094 / 8374 | 60 | 477 / 1333 | `WU` | 0.80 | 1774.14 / 25299.44 |

## 3. Consensus Negative & DoS Ceiling Assertions

| Profile | Epoch | Adversarial Scenario | Expected Consensus Reject | Actual | Result |
| :--- | :---: | :--- | :--- | :--- | :---: |
| `default` | 2 | `s1_0xc0_to_p2wpkh` | `InvalidS1DrainOutput` | `InvalidS1DrainOutput` | PASS |
| `default` | 2 | `s1_0xc0_to_p2tr` | `InvalidS1DrainOutput` | `InvalidS1DrainOutput` | PASS |
| `default` | 2 | `s1_0xc0_to_op-return-only` | `InvalidS1DrainOutput` | `InvalidS1DrainOutput` | PASS |
| `default` | 3 | `s2_disabled_0xc0_rejected` | `SuiteDisabled` | `SuiteDisabled` | PASS |
| `default` | 4 | `s2_canary_disabled_0xc8_rejected` | `SuiteDisabled` | `SuiteDisabled` | PASS |
| `default` | 4 | `block_cap_1334x60_80040_vcu_exceeded` | `VcuBudgetExceeded` | `VcuBudgetExceeded` | PASS |
| `legacy_v030` | 2 | `s1_0xc0_to_p2wpkh` | `InvalidS1DrainOutput` | `InvalidS1DrainOutput` | PASS |
| `legacy_v030` | 2 | `s1_0xc0_to_p2tr` | `InvalidS1DrainOutput` | `InvalidS1DrainOutput` | PASS |
| `legacy_v030` | 2 | `s1_0xc0_to_op-return-only` | `InvalidS1DrainOutput` | `InvalidS1DrainOutput` | PASS |
| `legacy_v030` | 3 | `s2_disabled_0xc0_rejected` | `SuiteDisabled` | `SuiteDisabled` | PASS |
| `legacy_v030` | 4 | `s2_canary_disabled_0xc2_rejected` | `SuiteDisabled` | `SuiteDisabled` | PASS |
