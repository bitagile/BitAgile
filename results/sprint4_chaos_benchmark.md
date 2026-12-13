# Sprint 4′ Chaos Rehearsal & 2D Block-Capacity Benchmark Report

## 1. Provenance & Invariant Summary

- **Protocol Spec Version**: `0.3.0` (`0xc6` excluded per ADR 0001)
- **Git Commit**: `5926165963a4495d508041b82c41d7c8e25e82b1`
- **`libbitagile_verify.a` SHA-256**: `e133a644a79ea84c2e77d49c2d6298b39bbf1899acfb9fe2fb362c393914b6c6`
- **Execution Mode**: `local-harness` (`100` timed verification iterations/suite)
- **Default Signet Receive Address (`(0xc0, 0xc2, 0xc4)`)**: `tb1zwjennf3zglxws0dxylpmg02z6v77jse3z7f74kjkf7pte4pckl2qftynyu`
- **BIP-441 Compat Signet Receive Address (`(0xc0, 0xc8, 0xca)`)**: `tb1zjc82quyrrupjwh6g5fmvyx2dgxwr38e7ga35re78zwn7ctp99vfsrxrttq`
- **Zero-Address-Change Survival Across All 3 Breaks**: `True` (`100%` funds recovered)

## 2. Four-Epoch Failover & 2D (`4 MWU` vs `80,000 VCU`) Throughput Table

| Profile | Epoch | Suite (`alg_tag`) | State | Witness (B) | Tx Size (vB / WU) | VCU | Max Tx/Blk (WU / VCU) | Bottleneck | Max TPS | Verify Median / P95 (µs) |
| :--- | :---: | :---: | :---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: |
| `default` | 1 | `0xc0` (`0x00`) | `S0` | 137 | 117 / 465 | 10 | 8600 / 8000 | `VCU` | 13.33 | 16.33 / 24.25 |
| `default` | 2 | `0xc0` (`0x00`) | `S1` | 137 | 158 / 629 | 10 | 6357 / 8000 | `WU` | 10.60 | 16.33 / 24.25 |
| `default` | 3 | `0xc2` (`0x03`) | `S0` | 3844 | 1055 / 4220 | 15 | 947 / 5333 | `WU` | 1.58 | 61.54 / 67.17 |
| `default` | 4 | `0xc4` (`0x12`) | `S0` | 7998 | 2094 / 8374 | 60 | 477 / 1333 | `WU` | 0.80 | 503.79 / 523.96 |
| `bip441compat` | 1 | `0xc0` (`0x00`) | `S0` | 137 | 117 / 465 | 10 | 8600 / 8000 | `VCU` | 13.33 | 16.33 / 24.25 |
| `bip441compat` | 2 | `0xc0` (`0x00`) | `S1` | 137 | 158 / 629 | 10 | 6357 / 8000 | `WU` | 10.60 | 16.33 / 24.25 |
| `bip441compat` | 3 | `0xc8` (`0x03`) | `S0` | 3844 | 1055 / 4220 | 15 | 947 / 5333 | `WU` | 1.58 | 61.54 / 67.17 |
| `bip441compat` | 4 | `0xca` (`0x12`) | `S0` | 7998 | 2094 / 8374 | 60 | 477 / 1333 | `WU` | 0.80 | 503.79 / 523.96 |

## 3. Consensus Negative & DoS Ceiling Assertions

| Profile | Epoch | Adversarial Scenario | Expected Consensus Reject | Actual | Result |
| :--- | :---: | :--- | :--- | :--- | :---: |
| `default` | 2 | `s1_0xc0_to_p2wpkh` | `InvalidS1DrainOutput` | `InvalidS1DrainOutput` | PASS |
| `default` | 2 | `s1_0xc0_to_p2tr` | `InvalidS1DrainOutput` | `InvalidS1DrainOutput` | PASS |
| `default` | 2 | `s1_0xc0_to_op-return-only` | `InvalidS1DrainOutput` | `InvalidS1DrainOutput` | PASS |
| `default` | 3 | `s2_disabled_0xc0_rejected` | `SuiteDisabled` | `SuiteDisabled` | PASS |
| `default` | 4 | `s2_canary_disabled_0xc2_rejected` | `SuiteDisabled` | `SuiteDisabled` | PASS |
| `default` | 4 | `block_cap_1334x60_80040_vcu_exceeded` | `VcuBudgetExceeded` | `VcuBudgetExceeded` | PASS |
| `bip441compat` | 2 | `s1_0xc0_to_p2wpkh` | `InvalidS1DrainOutput` | `InvalidS1DrainOutput` | PASS |
| `bip441compat` | 2 | `s1_0xc0_to_p2tr` | `InvalidS1DrainOutput` | `InvalidS1DrainOutput` | PASS |
| `bip441compat` | 2 | `s1_0xc0_to_op-return-only` | `InvalidS1DrainOutput` | `InvalidS1DrainOutput` | PASS |
| `bip441compat` | 3 | `s2_disabled_0xc0_rejected` | `SuiteDisabled` | `SuiteDisabled` | PASS |
| `bip441compat` | 4 | `s2_canary_disabled_0xc8_rejected` | `SuiteDisabled` | `SuiteDisabled` | PASS |
