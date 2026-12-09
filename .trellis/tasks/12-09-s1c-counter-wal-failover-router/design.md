# Technical Design: Sprint 1C — `counter_store` & `failover_router`

## Architecture & Module Contracts

```text
crates/agile-p2mr-wallet/src/
├── counter_store.rs     # AtomicCounterStore, CounterLease, DeviceSlotConfig
└── failover_router.rs   # SuiteHealthPolicy, OutputScriptKind, FailoverSelector, SpendPackage
```

1. **Capability-Token Write-Ahead Locking (`CounterLease`)**:
   - Make `CounterLease` constructible **only** by `AtomicCounterStore::advance_and_lock(&mut self, key_id: &[u8; 32])` after `sync_all()` + `rename()` + parent dir `sync_all()` succeeds.
   - `FailoverSelector::build_spend_witness` requires a `CounterLease` for any stateful signer (in Sprint 1, only the test-only `MockStatefulSigner`). Otherwise it falls back automatically to the stateless `0xc4` SLH-DSA leaf when `advance_and_lock` returns `Err(AgileWalletError::CounterRollbackDetected)`, making it structurally impossible in wallet code to emit a stateful hash signature before the counter increment hits disk.
2. **Lifecycle Policy & 2D `VCU` Validator (`failover_router.rs`)**:
   - `verify_agile_transaction(inputs: &[AgileTxInput], outputs: &[TxOutputScript], policy: &SuiteHealthPolicy) -> Result<TxVerificationReport, AgileWalletError>` follows the exact 5-step precedence defined in `.trellis/spec/backend/error-handling.md`:
     1. Reject `S2` disabled suite spends immediately (`SuiteDisabled`).
     2. If any input spends an `S1` isolated suite, verify every non-`OP_RETURN` output matches `0x52 0x20 <32 bytes>` (`InvalidS1DrainOutput`).
     3. Validate stack depths and compact control block geometry (`1 + 32*m`, `1 <= m <= 128`, parity bit = 1).
     4. Reconstruct and constant-time compare `P2MR` Merkle roots.
     5. Accumulate `VCU` (`<= 80,000 VCU`) and execute underlying `AgileCryptoSuite::verify`.
3. **Structured Redacted Telemetry**:
   - Emit `tracing::warn!` on `S1`/`S2` failover and `CounterRollbackDetected -> StatelessFallback` transitions, logging only `suite_id`, `leaf_depth`, `vbytes`, and `vcu` (never secret keys or MAC secrets).
