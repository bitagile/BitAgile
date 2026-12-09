# Dashboard D1: full-chain quantum exposure dataset pipeline

## Goal

Produce the data behind the **Bitcoin Quantum Exposure Dashboard** (`docs/influence-plan.md` §3). At a chosen block height, classify every unspent output in the UTXO set by public-key exposure, and emit a versioned, reproducible, aggregate-only dataset together with a published methodology.

## Read first

- `docs/influence-plan.md` §3: the dashboard rules (reproducible, aggregate-only, limitations stated).
- This task's `design.md`. **It is binding.**
- `.trellis/tasks/12-09-rm-exposure-scanner-cli/design.md` §2. Those are the classification rules this task reuses.
- `docs/specs/00-architecture-overview.md` §5, the threat model: long exposure vs short exposure.

## Dependencies

- **Start only after `12-09-rm-exposure-scanner-cli` has `review.md` = PASS.** This task pulls the scanner's classification code out into a shared crate.
- D2 (`12-09-rd2-exposure-dashboard-site`) consumes this task's dataset schema (design §4). D2 can run in parallel using a synthetic fixture.

## Allowed paths

- `tools/Cargo.toml` (new): turns `tools/` into a cargo workspace
- `tools/exposure-core/` (new): the shared library
- `tools/exposure-scanner/`: refactor only, so it depends on `exposure-core`. Its tests must keep passing unchanged.
- `tools/exposure-pipeline/` (new)
- `data/exposure/` (new): published datasets and the methodology. Only aggregate JSON goes here; no raw snapshots.
- `.trellis/tasks/12-09-rd1-exposure-dataset-pipeline/handoff.md`

## Requirements

- **R1 Shared classification.** Move the pure classification code and its types (`ExposureClass`, `RiskTier`, `classify`) from `exposure-scanner` into `exposure-core`. The scanner keeps identical behavior and passes all of its tests.
- **R2 Pipeline stages**, as described in design §2:
  1. UTXO snapshot at height H;
  2. building the set of distinct scriptPubKeys;
  3. a spend-history pass over blocks 0..H;
  4. classification;
  5. aggregation;
  6. dataset emission.
- **R3 Aggregates only.** The dataset contains totals by class, tier, output type, and creation-year bucket, plus Satoshi-era P2PK as its own category. **No per-address or per-outpoint data in published output.** Intermediate files go under a configurable work directory outside the repo.
- **R4 Validation.** The run fails unless:
  - the sum of all classified amounts equals `gettxoutsetinfo` `total_amount` at H, exactly in sats;
  - the classified output count equals `txouts`;
  - the snapshot's base block hash equals the block hash at H.
- **R5 Reproducibility.** The dataset metadata records:
  - height and block hash;
  - block timestamp;
  - Bitcoin Core version;
  - pipeline git commit;
  - methodology version;
  - the SHA-256 of the dataset file, written alongside it.
  Re-running at the same H with the same code must produce a byte-identical dataset: sort keys, and put no wall-clock time in the body. The generation timestamp goes in a separate `.meta.json` sidecar.
- **R6 Methodology.** Write `data/exposure/METHODOLOGY.md` (versioned, e.g. `methodology_version: 1`). It covers the definitions for every class, how "ever spent" is determined, the age buckets, and a **Limitations** section. Limitations must include at least:
  - lost or unspendable coins are counted;
  - exposure through xpubs can't be seen;
  - P2TR counts as exposed even if the holder only intends to spend through a script path;
  - P2SH/P2WSH spends that reveal only some of the keys;
  - the bound on hash-collision risk in the membership set;
  - exposure that exists only in the mempool is not counted.
- **R7 Testing without mainnet.**
  - Unit tests for snapshot parsing, using small fixtures generated on regtest.
  - A regtest end-to-end test, gated on `BITCOIND_RPC_URL`, that builds one case of each class (P2PK, reused P2WPKH, never-spent P2WPKH, P2TR, revealed 2-of-3 P2WSH multisig) and checks both the aggregates and the R4 validation.
- **R8 Operational limits.** Document the measured runtime, peak RAM, and disk use. Target: ≤ 16 GiB RAM on mainnet. The mainnet run is done by the project owner on their node; the implementer only needs regtest/signet.

## Acceptance Criteria

- [ ] `cd tools && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` passes with no network.
- [ ] The scanner tests from Track M still pass, and the scanner's CLI behavior is unchanged.
- [ ] The regtest end-to-end test passes when `BITCOIND_RPC_URL` is set. Running it twice at the same height gives byte-identical datasets.
- [ ] R4 validation is implemented, and a test proves that a forced mismatch aborts the run.
- [ ] `data/exposure/METHODOLOGY.md` exists with every R6 item.
- [ ] A JSON Schema test proves the dataset matches the design §4 schema.
- [ ] No per-address data in `data/exposure/`.
- [ ] `handoff.md` contains all 7 sections. It includes the exact mainnet run command for the owner, and the expected resource use.

## Out of Scope

- The website (D2), the hosting setup, live or real-time updates, mempool exposure, and mainnet publication (the owner decides that).
