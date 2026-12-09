# Track M: exposure scanner CLI (quantum key-exposure report)

## Goal

Build component C3a (`docs/roadmap.md` §2). It is a standalone, offline-first Rust CLI that takes a holder's addresses or output descriptors and reports which funds have exposed public keys. It sorts them into long-exposure risk (key already on chain) and short-exposure-only risk (key revealed only when spent). It also produces a migration-priority report.

This is the first commercial deliverable, under the quantum-risk assessment revenue line, and it is useful whatever migration design wins.

## Read first

- `docs/specs/00-architecture-overview.md` §5 (threat model: long vs short exposure).
- This task's `design.md`, which is **binding** for the classification rules, data sources, and output schema.

## Allowed paths

- `tools/exposure-scanner/`: a new standalone cargo project with its own `[workspace]`
- `.trellis/tasks/12-09-rm-exposure-scanner-cli/handoff.md`

## Requirements

- R1 **Inputs**:
  - a text file of addresses, one per line;
  - and/or a file of output descriptors (`wpkh(...)`, `tr(...)`, `pkh(...)`, `sh(wpkh(...))`, `wsh(multi(...))`) with a derivation range;
  - the network: mainnet, testnet, signet, or regtest.
- R2 **Data source**:
  - **Default: Bitcoin Core JSON-RPC.** The URL plus a cookie file or user/password; nothing leaves the machine.
  - Optional Esplora REST backend, behind an explicit `--esplora-url` flag. When it's used, the CLI must print a privacy warning to stderr that addresses are being sent to a third party.
  - Never use a third-party backend by default.
- R3 **Classification** exactly per design §2. Each address or output gets one exposure class and one risk tier.
- R4 **Outputs**:
  - `report.json`, with the schema from design §3;
  - `report.md`, with totals by class and tier, the top 20 holdings by value at risk, and migration-priority guidance;
  - exit code 0 on success, 2 on partial data (some lookups failed and are listed), and 1 on error.
- R5 **Testing without the network**:
  - the RPC/Esplora layer sits behind a trait;
  - unit tests use recorded fixtures with at least one case per exposure class;
  - one optional integration test runs against a local regtest `bitcoind` when `BITCOIND_RPC_URL` is set, and is skipped otherwise.
- R6 **Hygiene**:
  - no private keys are ever accepted;
  - xpubs inside descriptors are not logged;
  - `#![forbid(unsafe_code)]`;
  - `cargo clippy -- -D warnings` passes.

## Acceptance Criteria

- [ ] `cd tools/exposure-scanner && cargo test` passes using fixtures only, with no network.
- [ ] Each of the design §2 classes has at least one fixture test with the expected class and tier.
- [ ] Running against the fixture backend produces `report.json`, which validates against the design §3 schema (a test checks this), and `report.md`.
- [ ] Esplora mode prints the privacy warning (a test checks this).
- [ ] `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` pass.
- [ ] `handoff.md` contains all 7 sections.

## Out of Scope

- The post-activation sweep tool (C3b), a GUI, scanning the full UTXO set, price feeds (value is in sats only), and MPC wallet integrations.
