# Implement: Track M

1. **Scaffold**: create `tools/exposure-scanner/` with its own `[workspace]`, the design §1 modules, and `#![forbid(unsafe_code)]`. Checkpoint: `cargo build` passes.
2. **classify.rs first**: implement the design §2 table as a pure function. Write one table-driven test per class and per flag. Checkpoint: the tests pass.
3. **Input parsing**:
   - Parse addresses with the `bitcoin` crate, checking the network.
   - Expand descriptors with `miniscript` over `--range start..end`.
   - Never log xpubs; use `descriptor_ref` indices instead.
4. **Fixture backend**:
   - Create recorded JSON fixtures under `tests/fixtures/`, with at least one case per class, including a P2PK and a P2TR case.
   - It's fine to build fixtures by hand from known public mainnet examples or from regtest. Record where each one came from in `tests/fixtures/README.md`.
5. **Report**:
   - `report.json` follows design §3. Add a test that checks it against the schema; a hand-written struct comparison or the `jsonschema` crate both work.
   - `report.md` follows design §4.
6. **Esplora backend**:
   - Use blocking `reqwest` with rustls.
   - Print the privacy warning to stderr. Add a test that the warning is emitted, with the HTTP mocked or the client injected.
7. **RPC backend**:
   - Implement the watch-only descriptor-wallet flow from design §1, using a new wallet name and never an existing wallet.
   - Add an optional integration test gated on `BITCOIND_RPC_URL`.
8. **CLI and exit codes**: exit 0 on success, 2 on partial data, 1 on error. `--help` documents the privacy trade-off.
9. **Handoff**: write `handoff.md`, then stop.

## Validation commands (put all of them in the handoff, with exit codes)

```bash
cd tools/exposure-scanner && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cd tools/exposure-scanner && cargo run -- --network mainnet --addresses tests/fixtures/addresses.txt --backend fixture --out /tmp/es-out && ls /tmp/es-out
git status --short
```

## Rules

- No commits and no pushes.
- Edit only the allowed paths.
- Never accept private keys.
- No network access in default tests.
