# Vendored BIP-360 Test Vectors

## Upstream Source

- **Repository**: `https://github.com/bitcoin/bips`
- **Pinned Commit**: `c1adae92e056679a24d0849d46a9909e5f3cbf93` (`2026-12-09 09:20:17 -0600`, `Merge pull request #2388 from JeremyRubin/revert-bip360-depth-zero-auto-success`, BIP-360 Version `0.13.0`)
- **Upstream Directory**: `bip-0360/ref-impl/common/tests/data/`
- **Canonical URLs**:
  - `https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0360/ref-impl/common/tests/data/p2mr_construction.json`
  - `https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0360/ref-impl/common/tests/data/p2mr_pqc_construction.json`
  - `https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0360/ref-impl/common/tests/data/p2mr_spending.json`
- **License**: BSD-3-Clause (matching `bip-0360.mediawiki`)

## Extraction Notes

All three JSON files are vendored verbatim with zero manual edits:

1. `p2mr_construction.json` — 8 output-construction test vectors (2 error cases: `internalPubkey` misuse and `null` script tree; 1 single-leaf `m = 0` tree; 1 mixed-version `[0xc0, 0xfa]` tree; 4 multi-leaf `0xc0` tapscript trees including Lightning, 3-leaf nested, and duplicate-leaf trees).
2. `p2mr_pqc_construction.json` — 7 output-construction test vectors using experimental PQC-style `OP_SUBSTR` scripts under `leafVersion = 192` (`0xc0`) and `250` (`0xfa`).
3. `p2mr_spending.json` — 12 valid script-path input spends across 3 transactions (covering depth 0, depth 1, depth 2, maximum depth `m = 128`, annex-bearing witnesses, unknown leaf version `0xfa`, and BIP-342 `SIGHASH` modes) plus 11 invalid spend vectors (`invalid_signature`, `tampered_merkle_path`, `control_byte_low_bit_zero`, `single_witness_element`, `two_elements_ending_in_annex`, `control_block_too_deep` at `m = 129`, `empty_witness`, `empty_control_block`, `control_block_bad_length`, `undefined_hash_type`, and `depth_zero_missing_signature`).

## Policy Note on Depth-0 (`m = 0`) Trees

Upstream BIP-360 `0.13.0` (`c1adae92`) restored normal script execution for depth-0 (`m = 0`) single-leaf trees at the consensus layer while explicitly noting that wallet policy may still discourage creating depth-0 trees. BitAgile `P2mrTreeBuilder` (under both `P2mrProfile::BitAgile` and `P2mrProfile::Bip360Plain`) and `CompactControlBlock` enforce `m >= 1` per Spec 01 §1.2; `tests/bip360_vectors.rs` verifies both byte-exact BIP-360 `TapLeaf` / `ScriptPubKey` / `Bech32m` construction on the depth-0 vectors and BitAgile's `m >= 1` builder/control-block policy guard.
