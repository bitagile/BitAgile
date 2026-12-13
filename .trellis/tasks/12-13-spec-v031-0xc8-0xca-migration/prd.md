# PRD: Spec 01 Draft v0.3.1 `(0xc8, 0xca)` Default P2MR Leaf Renumbering & Sub-option K1 KeyGen Decoupling

## Goal
Accept and implement `ADR 0002` (`Option b` + `Sub-option K1`):
1. Renumber canonical BitAgile post-quantum `P2MR` leaf versions from `(0xc2, 0xc4)` to collision-free **`(0xc8, 0xca)`** (`0xc8` = `SUITE_LATTICE`, `0xca` = `SUITE_HASH_NATIVE`), leaving `0xc2` and `0xc4` clear for upstream Bitcoin Script revisions (such as BIP-440/441 `0xc2` Tapleaf in Inquisition PR #119) and keeping `0xc6` reserved per ADR 0001.
2. Decouple `Spec 01` §3.2 `SHAKE256` keygen seed derivation from wire `leaf_version` by using immutable logical **`suite_family_id`** (`0x01` = structured lattice, `0x02` = symmetric hash-only, matching `suite_family'` in `m/360'/.../suite_family'/...`), ensuring any future wire `leaf_version` renumbering never alters derived post-quantum `(pk, sk)` pairs.
3. Update normative specs (`Specs 00, 01, 02, 04`), BIP mediawiki, outreach docs, Rust workspace crates, C++ FFI & Bitcoin Inquisition `0002..0003` patches, and golden cross-implementation vectors (`sprint1_p2mr_vectors.json`, `signet_three_break_repro.json`).
