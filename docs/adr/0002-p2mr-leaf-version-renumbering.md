# ADR 0002: Renumbering BitAgile post-quantum `P2MR` leaf versions to eliminate the BIP-441 (`0xc2`) collision

- **Status**: **Proposed** (ready for project-owner decision; normative edits to Specs 00–04 and crate defaults remain gated on owner acceptance, following the ADR 0001 workflow)
- **Date**: 2026-12-13
- **Deciders**: project owner
- **Related**: [`docs/specs/01-bip-agile-p2mr-and-hd-wallet.md`](../specs/01-bip-agile-p2mr-and-hd-wallet.md) §1–§3, [`docs/specs/01-v0.3.1-renumbering-plan.md`](../specs/01-v0.3.1-renumbering-plan.md), [`docs/adr/0001-stark-verifier-architecture.md`](./0001-stark-verifier-architecture.md), Track R3 report (`research/inquisition/report.md` §5.1)

## Context

In `Spec 01` (Draft v0.3.0, §2), BitAgile assigns even BIP-360 `leaf_version` values right above `0xc0` (BIP-342 tapscript):

| Current `leaf_version` (v0.3.0) | Assignment | Notes |
| :--- | :--- | :--- |
| `0xc0` | `SUITE_CLASSICAL` (`secp256k1` Schnorr, BIP-342) | Unchanged upstream tapscript |
| `0xc2` | `SUITE_LATTICE` (`FN-DSA` / `ML-DSA` via `OP_CHECKAGILESIG`) | **Collides with BIP-441 Tapleaf `0xc2`** |
| `0xc4` | `SUITE_HASH_NATIVE` (`SHRINCS` / `SHRIMPS` / `SLH-DSA` via `OP_CHECKAGILESIG`) | Adjacent low-even slot likely targeted by follow-on Script revisions |
| `0xc6` | Reserved (unassigned in v1 per ADR 0001) | Formerly `OP_STARK_VERIFY`; wallets MUST NOT create `0xc6` leaves |

During Track R3 (`research/inquisition/report.md` §5.1), auditing open pull requests against `bitcoin-inquisition/bitcoin` (`29.x`) identified **[Inquisition PR #119 (`BIN-2026-0441-000`)](https://github.com/bitcoin-inquisition/bitcoin/pull/119)**, which implements **BIP-440 and BIP-441 (Script Restoration / Varops Budget)** under **Tapleaf version `0xc2`**.

This collision creates three concrete protocol and engineering problems:

1. **Broken composability inside `P2MR` (`Witness v2`) trees**: BIP-360 (`P2MR`) is an output container designed to host any present or future tapscript leaf version without a Vulnerable Key Path. If Bitcoin adopts both BIP-360 and BIP-441, users will naturally want to combine restored-script `0xc2` leaves (covenants, vaults, multisig policies) with post-quantum fallback leaves inside the **same** `P2MR` Merkle tree. That is impossible if BitAgile claims `0xc2`.
2. **Inquisition co-deployment friction**: In Sprint 3′ and Sprint 4′, we had to introduce a runtime toggle (`-bitagileleafprofile=default|bip441compat`) mapping lattice and hash leaves to `(0xc8, 0xca)` so nodes can co-deploy alongside PR #119 without `EvalScript` dispatch conflicts. Carrying two wire leaf profiles permanently doubles test-vector surfaces and invites wallet interoperability bugs.
3. **Key-derivation coupling in `Spec 01` §3.2**: `Spec 01` §3.2 currently feeds `suite_id = leaf_version` (`0xc2` or `0xc4`) directly into the `SHAKE256` keygen stream:
   ```text
   stream = SHAKE256("BitAgile-KeyGen-v1" || suite_id || alg_tag || leaf_entropy_32)
   ```
   Coupling key generation to a wire script `leaf_version` means any future `leaf_version` renumbering negotiated during `bitcoin-dev` review would silently alter derived post-quantum `(pk, sk)` pairs for the same mnemonic.

Per `Spec 01` §1's pre-activation rule, **zero mainnet BitAgile `P2MR` outputs exist today** (creating `0xc2`/`0xc4` outputs on mainnet before soft-fork activation is strictly forbidden). Now—before external security review (W3) and `bitcoin-dev` submission (M3)—is the lowest-cost moment to eliminate the collision cleanly.

## Options

- **(a) Status quo: keep `(0xc2, 0xc4)` as normative defaults and scope execution strictly to `witversion == 2` (`P2MR`), retaining `-bitagileleafprofile=bip441compat` as an optional workaround.**
- **(b) Renumber normative post-quantum leaves to `(0xc8, 0xca)` in Spec 01 v0.3.1, leaving `0xc2` and `0xc4` free for upstream Bitcoin Script revisions and `0xc6` reserved per ADR 0001.**
- **(c) Renumber into the upper-even block `(0xe0, 0xe2)` to leave a 15-slot contiguous runway (`0xc2..0xde`) for general Bitcoin Script upgrades.**
- **(d) Merge all post-quantum suites under a single `leaf_version` (`0xc8`) and dispatch exclusively via `alg_tag`.**

Separately, for any renumbering option `(b)` or `(c)`, we must resolve the `Spec 01` §3.2 `KeyGen` domain-tag question:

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
| **Existing implementation & vector coverage** | Default in v0.3.0 | **Already implemented & vector-tested** as `bip441compat` in `bitagile-ffi`, `0003` patch, `sim_algo_compromise.py`, and `signet_three_break_repro.json` ✅ | Needs constant change (`0xc8/0xca -> 0xe0/0xe2`) and vector regeneration | Requires breaking `SuiteHealthPolicy` & FFI per-leaf dispatch model ✗ |

### Measured Parity Evidence from Sprint 4′ (`s4b` & `s4d`)

In Sprint 4′ (`results/sprint4_chaos_benchmark.json` and `tests/vectors/signet_three_break_repro.json`), `(0xc0, 0xc8, 0xca)` was measured side-by-side against `(0xc0, 0xc2, 0xc4)`:

- Witness byte lengths (`137 B`, `3,844 B`, `7,998 B`), virtual sizes (`117 vB`, `158 vB`, `1,055 vB`, `2,094 vB`), transaction weights (`465 WU`, `629 WU`, `4,220 WU`, `8,374 WU`), and `VCU` costs (`10`, `15`, `60`) are **bit-count identical**.
- Only the 1-byte `leaf_version` tag inside `TapLeaf` and `control_block[0]` (`0xc9` / `0xcb` with parity bit `1`, instead of `0xc3` / `0xc5`) changes, yielding Signet address `tb1zjc82quyrrupjwh6g5fmvyx2dgxwr38e7ga35re78zwn7ctp99vfsrxrttq` (`merkle_root = 960ea070831f03275f48a276c2194d419c389f3e476341e7c713a7ec2c252b13`).

## Decision (proposed)

1. **Adopt Option (b): renumber BitAgile's normative post-quantum `P2MR` leaf versions to `0xc8` (`SUITE_LATTICE`) and `0xca` (`SUITE_HASH_NATIVE`) in `Spec 01` Draft v0.3.1.**
   - `0xc0` remains standard BIP-342 tapscript (`SUITE_CLASSICAL`).
   - `0xc2` and `0xc4` are explicitly left untouched for upstream Bitcoin Script revisions (such as BIP-440/441 Script Restoration in `0xc2`), allowing a single `P2MR` output to mix BIP-441 covenant/vault leaves (`0xc2`) with BitAgile post-quantum recovery leaves (`0xc8`, `0xca`).
   - `0xc6` remains unassigned and reserved per ADR 0001.
2. **Adopt Sub-option K1 for `Spec 01` §3.2 key generation**: decouple `SHAKE256` keygen domain separation from wire `leaf_version` by defining `suite_family_id` (`0x01` = structured lattice, `0x02` = symmetric hash-only, matching `suite_family'` in `m/360'/coin_type'/account'/suite_family'/...`). If later BIP number assignment or `bitcoin-dev` review shifts wire `leaf_version` bytes (for instance to `0xe0`/`0xe2`, Option c), derived wallet public/secret keys remain 100% invariant.
3. **Deprecate dual leaf-profile configuration once v0.3.1 lands**: collapse `-bitagileleafprofile` so `(0xc0, 0xc8, 0xca)` is the single canonical default, retaining `-bitagileleafprofile=legacy_v030` (`0xc2, 0xc4`) only temporarily on local test harnesses if needed during PR transition.
4. **Reject Option (d)**: keeping distinct `leaf_version` bytes for lattice (`0xc8`) and hash-only (`0xca`) preserves O(1) assumption-family identification directly from `control_block[0] & 0xfe` for `P2mrTreeBuilder` orthogonality enforcement (Invariant I2) and `S2` circuit-breaker checks before parsing leaf script bodies.

## Consequences

- **No immediate normative mutation in this PR**: Following the governance precedent of ADR 0001 (PR #22 → PR #23), this PR records the proposed decision and commits the exact file-by-file change specification in [`docs/specs/01-v0.3.1-renumbering-plan.md`](../specs/01-v0.3.1-renumbering-plan.md). Once the project owner marks this ADR **Accepted**, a single clean follow-up PR (`spec/v0.3.1-leaf-renumber-0xc8-0xca`) applies the edits across `Specs 00–04`, `agile-primitives`, `agile-p2mr-wallet`, `bitagile-ffi`, `inquisition/`, and golden JSON vectors.
- **Zero mainnet breakage**: Because `Spec 01` §1 prohibits mainnet BitAgile outputs prior to activation, changing `(0xc2, 0xc4) -> (0xc8, 0xca)` and `suite_id -> suite_family_id` before external security review (W3) affects only pre-v1 Signet/Regtest test vectors.
- **Stronger upstream posture (`docs/credibility-plan.md` W1)**: Eliminating the `0xc2` collision proactively demonstrates respect for concurrent Inquisition deployments (PR #119) and enables joint `BIP-360 + BIP-441 + BitAgile` testing on a single node binary.
