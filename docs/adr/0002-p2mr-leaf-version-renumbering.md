# ADR 0002: Renumbering BitAgile post-quantum `P2MR` leaf versions to eliminate the BIP-441 (`0xc2`) collision

- **Status**: **Accepted** (Option (b) `(0xc8, 0xca)` + Sub-option K1 `suite_family_id` keygen decoupling accepted 2026-12-13; implemented in Spec 01 Draft v0.3.1)
- **Date**: 2026-12-13
- **Deciders**: project owner
- **Related**: [`docs/specs/01-bip-agile-p2mr-and-hd-wallet.md`](../specs/01-bip-agile-p2mr-and-hd-wallet.md) §1–§3, [`docs/specs/01-v0.3.1-renumbering-plan.md`](../specs/01-v0.3.1-renumbering-plan.md), [`docs/adr/0001-stark-verifier-architecture.md`](./0001-stark-verifier-architecture.md), Track R3 report (`research/inquisition/report.md` §5.1)

## Context

In `Spec 01` (Draft v0.3.0, §2), BitAgile assigned even BIP-360 `leaf_version` values right above `0xc0` (BIP-342 tapscript):

| Former `leaf_version` (v0.3.0) | Assignment | Notes |
| :--- | :--- | :--- |
| `0xc0` | `SUITE_CLASSICAL` (`secp256k1` Schnorr, BIP-342) | Unchanged upstream tapscript |
| `0xc2` | `SUITE_LATTICE` (`FN-DSA` / `ML-DSA` via `OP_CHECKAGILESIG`) | **Collided with BIP-441 Tapleaf `0xc2`** |
| `0xc4` | `SUITE_HASH_NATIVE` (`SHRINCS` / `SHRIMPS` / `SLH-DSA` via `OP_CHECKAGILESIG`) | Adjacent low-even slot likely targeted by follow-on Script revisions |
| `0xc6` | Reserved (unassigned in v1 per ADR 0001) | Formerly `OP_STARK_VERIFY`; wallets MUST NOT create `0xc6` leaves |

During Track R3 (`research/inquisition/report.md` §5.1), auditing open pull requests against `bitcoin-inquisition/bitcoin` (`29.x`) identified **[Inquisition PR #119 (`BIN-2026-0441-000`)](https://github.com/bitcoin-inquisition/bitcoin/pull/119)**, which implements **BIP-440 and BIP-441 (Script Restoration / Varops Budget)** under **Tapleaf version `0xc2`**.

This collision created three concrete protocol and engineering problems:

1. **Broken composability inside `P2MR` (`Witness v2`) trees**: BIP-360 (`P2MR`) is an output container designed to host any present or future tapscript leaf version without a Vulnerable Key Path. If Bitcoin adopts both BIP-360 and BIP-441, users will naturally want to combine restored-script `0xc2` leaves (covenants, vaults, multisig policies) with post-quantum fallback leaves inside the **same** `P2MR` Merkle tree. That is impossible if BitAgile claims `0xc2`.
2. **Inquisition co-deployment friction**: In Sprint 3′ and Sprint 4′, we had to introduce a runtime toggle (`-bitagileleafprofile=default|bip441compat`) mapping lattice and hash leaves to `(0xc8, 0xca)` so nodes can co-deploy alongside PR #119 without `EvalScript` dispatch conflicts. Carrying two wire leaf profiles permanently doubles test-vector surfaces and invites wallet interoperability bugs.
3. **Key-derivation coupling in `Spec 01` §3.2**: `Spec 01` v0.3.0 §3.2 fed `suite_id = leaf_version` (`0xc2` or `0xc4`) directly into the `SHAKE256` keygen stream:
   ```text
   stream = SHAKE256("BitAgile-KeyGen-v1" || suite_id || alg_tag || leaf_entropy_32)
   ```
   Coupling key generation to a wire script `leaf_version` meant any future `leaf_version` renumbering negotiated during `bitcoin-dev` review would silently alter derived post-quantum `(pk, sk)` pairs for the same mnemonic.

Per `Spec 01` §1's pre-activation rule, **zero mainnet BitAgile `P2MR` outputs exist today** (creating post-quantum BitAgile outputs on mainnet before soft-fork activation is strictly forbidden). Eliminating the collision before external security review (W3) and `bitcoin-dev` submission (M3) carries zero mainnet migration cost.

## Options

- **(a) Status quo: keep `(0xc2, 0xc4)` as normative defaults and scope execution strictly to `witversion == 2` (`P2MR`), retaining `-bitagileleafprofile=bip441compat` as an optional workaround.**
- **(b) Renumber normative post-quantum leaves to `(0xc8, 0xca)` in Spec 01 v0.3.1, leaving `0xc2` and `0xc4` free for upstream Bitcoin Script revisions and `0xc6` reserved per ADR 0001.**
- **(c) Renumber into the upper-even block `(0xe0, 0xe2)` to leave a 15-slot contiguous runway (`0xc2..0xde`) for general Bitcoin Script upgrades.**
- **(d) Merge all post-quantum suites under a single `leaf_version` (`0xc8`) and dispatch exclusively via `alg_tag`.**

Separately, for any renumbering option `(b)` or `(c)`, we resolved the `Spec 01` §3.2 `KeyGen` domain-tag question:

- **Sub-option K1 (Decouple `KeyGen` from wire `leaf_version`)**: Replace `suite_id` (`leaf_version`) in `SHAKE256("BitAgile-KeyGen-v1" || ...)` with an immutable logical `suite_family_id` (`0x01` = structured lattice, `0x02` = symmetric hash-only, matching `suite_family'` in `m/360'/.../suite_family'/...`), so wire `leaf_version` assignments can never alter derived key pairs.
- **Sub-option K2 (Keep `suite_id == leaf_version` and update once to `0xc8`/`0xca`)**: Simpler diff to `Spec 01` §3.2 text, at the cost of remaining coupled if `bitcoin-dev` reviewers later request `0xe0`/`0xe2` (`Option c`).

## Evaluation

| Criterion | (a) Keep `(0xc2, 0xc4)` | (b) Renumber to `(0xc8, 0xca)` | (c) Renumber to `(0xe0, 0xe2)` | (d) Single `0xc8` leaf (`alg_tag`-only) |
| :--- | :--- | :--- | :--- | :--- |
| **Inquisition PR #119 (BIP-441 `0xc2`) compatibility** | Collides if BIP-441 applies to `P2MR` ✗ | **Zero collision** ✅ | **Zero collision** ✅ | **Zero collision** ✅ |
| **Composability of BIP-441 vaults + PQ fallback in one `P2MR` tree** | Impossible (`0xc2` overloaded) ✗ | **Supported natively** ✅ | **Supported natively** ✅ | **Supported natively** ✅ |
| **Buffer for near-term Core Script upgrades (`0xc2`, `0xc4`)** | None ✗ | Leaves `0xc2`, `0xc4` open (`0xc6` reserved) ✅ | Leaves `0xc2..0xde` (`15` even slots) open ✅ | Leaves `0xc2`, `0xc4` open ✅ |
| **O(1) `S2` circuit-breaker check from `control_block[0]` alone** | Yes (`c[0] & 0xfe`) ✅ | **Yes (`c[0] & 0xfe`)** ✅ | **Yes (`c[0] & 0xfe`)** ✅ | **No** — lattice vs. hash shares `c[0]`, requiring script parse ✗ |
| **Wire size, `WU`, and `VCU` impact** | Baseline (`117 / 1,055 / 2,094 vB`) | **0-byte, 0-WU, 0-VCU difference** (measured in Sprint 4′B/4′D) ✅ | **0-byte, 0-WU, 0-VCU difference** ✅ | **0-byte, 0-WU, 0-VCU difference** ✅ |

## Decision

1. **Adopt Option (b): renumber BitAgile's normative post-quantum `P2MR` leaf versions to `0xc8` (`SUITE_LATTICE`) and `0xca` (`SUITE_HASH_NATIVE`) in `Spec 01` Draft v0.3.1.**
   - `0xc0` remains standard BIP-342 tapscript (`SUITE_CLASSICAL`).
   - `0xc2` and `0xc4` are left untouched for upstream Bitcoin Script revisions (such as BIP-440/441 Script Restoration in `0xc2`), allowing a single `P2MR` output to mix BIP-441 covenant/vault leaves (`0xc2`) with BitAgile post-quantum recovery leaves (`0xc8`, `0xca`).
   - `0xc6` remains unassigned and reserved per ADR 0001.
2. **Adopt Sub-option K1 for `Spec 01` §3.2 key generation**: decouple `SHAKE256` keygen domain separation from wire `leaf_version` by defining `suite_family_id` (`0x01` = structured lattice, `0x02` = symmetric hash-only, matching `suite_family'` in `m/360'/coin_type'/account'/suite_family'/...`). If later BIP number assignment or `bitcoin-dev` review shifts wire `leaf_version` bytes, derived wallet public/secret keys remain 100% invariant.
3. **Promote `(0xc0, 0xc8, 0xca)` as the canonical `default` leaf profile**: `-bitagileleafprofile=default` (and `bip441compat` as a compatibility alias) uses `(0xc0, 0xc8, 0xca)`, while `-bitagileleafprofile=legacy_v030` retains `(0xc0, 0xc2, 0xc4)` strictly for legacy transition testing.
4. **Reject Option (d)**: keeping distinct `leaf_version` bytes for lattice (`0xc8`) and hash-only (`0xca`) preserves O(1) assumption-family identification directly from `control_block[0] & 0xfe` for `P2mrTreeBuilder` orthogonality enforcement (Invariant I2) and `S2` circuit-breaker checks before parsing leaf script bodies.

## Consequences

- **Implemented across Specs & Workspace (`Draft v0.3.1`)**: Normative edits applied across `Specs 00, 01, 02, 04`, `docs/bips/bip-suite-lifecycle.mediawiki`, outreach briefings, `agile-primitives`, `agile-p2mr-wallet`, `bitagile-ffi`, `inquisition/` patches `0002..0003`, and regenerated golden JSON vectors.
- **Zero mainnet breakage**: Affects only pre-v1 Signet/Regtest test vectors.
- **Stronger upstream posture (`docs/credibility-plan.md` W1)**: Eliminates the `0xc2` collision proactively and enables joint `BIP-360 + BIP-441 + BitAgile` deployment on a single Bitcoin Inquisition node binary with zero runtime flags.
