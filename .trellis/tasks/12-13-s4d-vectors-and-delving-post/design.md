# Technical Design: Sprint 4′D — Reproducible Vector Schema & Evidence-First Outreach

## Vector Schema Hygiene (`tests/vectors/signet_three_break_repro.json`)

- Contains **public verification artifacts only** (`merkle_root_hex`, `script_pubkey_hex`, `signet_bech32m_address`, `epochs[]` with `tx_hex`, `utxo_spent`, `sighash_hex`, `witness_stack_hex[]`, `expected_valid`, `expected_reject_reason`, `expected_vcu`, `tx_weight_wu`, `tx_vbytes`), plus `provenance: { spec_version: "0.3.0", git_commit, libbitagile_verify_sha256 }`.
- Automated grep/unit assertion ensures zero private scalars, BIP-39 words, or 64-byte master seeds appear anywhere in `tests/vectors/signet_three_break_repro.json`.

## Editorial & Credibility Constraints (`docs/outreach/*`)

- Upholds all five public commitments in `docs/credibility-plan.md` §2 (no token/fork/fees/patents, upstream credit first, every claim paired with reproducible command/vector, neutral open licensing, review before promotion) and all prohibitions in `docs/influence-plan.md` §7 (no alarmist timelines, no untagged estimates, complementary framing with BIP-360/361).
