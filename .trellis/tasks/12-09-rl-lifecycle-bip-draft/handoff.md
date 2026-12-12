# Handoff: Track L — Standalone Suite Lifecycle BIP Draft (`docs/bips/bip-suite-lifecycle.mediawiki`)

## 1. Summary

Authored BitAgile component C2 (`docs/roadmap.md` §2) as a standalone, self-contained BIP 2 / BIP 3 MediaWiki draft (`docs/bips/bip-suite-lifecycle.mediawiki`) together with a one-paragraph directory disclaimer (`docs/bips/README.md`). The specification formalizes a suite-generic three-state consensus lifecycle (`S0` Active, `S1` Drain-Only Isolation, `S2` Bare-Signature Disablement), an abstract `Suite Registry` (`ResolveSuite` / `ResolveSuites`) worked through for both `SUITE_SECP256K1` and a hypothetical lattice suite (`SUITE_LATTICE_MLDSA44`), RFC 2119 input/output validation rules (including the Witness v2+ Drain-Only Output Rule and prohibition on reverse transitions or 100%-`OP_RETURN` drain burns), dual-speed activation (scheduled version-bits windows + on-chain canary fast-track with game-theoretic risks in `Rationale`), Commit-Delay-Reveal (`CDR`) for unexposed legacy keys at `S2`, the explicit freeze exception for unmigrated on-chain key-exposed outputs, and a non-competitive framework mapping to BIP 360 and BIP 361 with zero normative dependence on `0xc6` or `OP_STARK_VERIFY`.

## 2. Deliverables & Paths

- `docs/bips/bip-suite-lifecycle.mediawiki` — Standalone BIP draft (`BIP: ?`, `Layer: Consensus (soft fork)`, `Requires: 360`) containing all 11 R1 sections (`Abstract`, `Motivation`, `Specification`, `Rationale`, `Backwards Compatibility`, `Deployment`, `Reference Implementation`, `Test Vectors`, `Related Work`, `Acknowledgements`, `References`) plus a closing R8 HTML comment cataloging every intentional deviation from Spec 02 v0.2.0.
- `docs/bips/README.md` — Single-paragraph notice clarifying that files under `docs/bips/` are unnumbered working drafts that have not been submitted to `bitcoin/bips` or `bitcoin-dev`.
- `.trellis/tasks/12-09-rl-lifecycle-bip-draft/handoff.md` — This 7-section handoff record.

## 3. Verification Commands & Outputs

Executed from `/Users/isaac/workspace/AI/BitAgile` on branch `docs/rl-lifecycle-bip-draft`:

1. `test -f docs/bips/bip-suite-lifecycle.mediawiki && echo ok`
   - Output: `ok`
   - Exit code: `0`
2. `grep -nE "0xc6|OP_STARK_VERIFY" docs/bips/bip-suite-lifecycle.mediawiki`
   - Output: matches only line `146` (`==Rationale==` -> `===Why Seed-Lifting Is Not Required in Consensus===`) and lines `227`, `228`, `232`, `236` (closing `<!-- R8 ... -->` HTML comment); **0 matches** in `==Specification==` or `==Deployment==`.
   - Exit code: `0`
3. `sed -e 's/<[^>]*>//g' docs/bips/bip-suite-lifecycle.mediawiki | wc -w`
   - Output: `3903` words total (`3529` words excluding `==References==` and the R8 comment — strictly within the 1,500–4,000 word target).
   - Exit code: `0`
4. `git status --short` (verified on staged tree prior to commit)
   - Staged paths (`git diff --cached --name-only`): `docs/bips/README.md`, `docs/bips/bip-suite-lifecycle.mediawiki`, `.trellis/tasks/12-09-rl-lifecycle-bip-draft/handoff.md` (only allowed paths staged; pre-existing unstaged local scratch artifacts excluded).
   - Exit code: `0`

## 4. Key Design Decisions

- **Abstract `Suite Registry` (`ResolveSuites`)**: Rather than coupling the lifecycle state machine to BitAgile's internal leaf table, `ResolveSuites(input)` binds spends either by legacy output script evaluation (`SUITE_SECP256K1`) or by `(witness_v2, leaf_version, alg_tag)` under BIP 360 `P2MR`. Hybrid `AND` scripts resolve to all executed signature suites, whereas unexecuted `P2MR` sibling leaves or untaken `OP_IF` branches do not resolve to a suite.
- **Complete State × Input/Output Matrix**: Defined every combination of `{S0, S1, S2}` against `{bare-signature spend, matured CDR spend, orthogonal P2MR sibling spend, transaction output constraint}`, explicitly forbidding reverse state transitions (`S1 -> S0`, `S2 -> S1`, `S2 -> S0`) and 100%-`OP_RETURN` drain burns.
- **Framework Positioning Relative to BIP 361**: Mapped BIP 361 Phase A (~160,000 blocks) to `S1` and Phase B to `S2` + rescue, positioning this BIP as the reusable multi-suite state-machine framework in which BIP 361's `secp256k1` sunset is expressed rather than a competing proposal.

## 5. Deviations & Proposed Spec 02 Changes

Per `prd.md` ("Out of Scope: changing Spec 02 — list proposed changes in the handoff instead"), `docs/specs/02-lifecycle-circuit-breaker.md` (currently at v0.3.0 on `main`) already incorporated ADR 0001's removal of `0xc6` from normative v1 scope, and we recommend four follow-up tightening edits to Spec 02 in a future spec patch so it stays 100% isomorphic with `bip-suite-lifecycle.mediawiki`:

1. **Spec 02 §2.1 (Irreversibility & Zero-Destination Drain Guard)**: Explicitly add two normative sentences matching R3 of the BIP draft: (a) reverse transitions (`S1 -> S0`, `S2 -> S1`, `S2 -> S0`) are consensus-forbidden (a fixed algorithm requires a new `suite_id` / `alg_tag`), and (b) a transaction subject to the `S1` / CDR Drain-Only Output Rule MUST include at least one Witness v2+ output (cannot burn 100% of value to `OP_RETURN`).
2. **Spec 02 §2.0 / §2.1 (Multi-Check Input Resolution)**: Clarify that in hybrid `AND` or multisig scripts executing multiple suites, every actually evaluated signature check's suite applies (most restrictive state wins), whereas unexecuted `OP_IF` branches and unspent sibling `P2MR` leaves do not trigger `S1`/`S2` restrictions.
3. **Spec 02 §2.2 (Canary Open Risks & Anti-Sniping Rule)**: Add a requirement that the on-chain canary trigger MUST NOT bind to a specific payout address (preventing mempool fee-sniping of the canary proof) and cross-reference the three open canary risks (solution withholding / silent sweeping, weak-canary griefing, and instance-generation bugs).
4. **Spec 02 §1 / §3.3 (BIP 360 Version Reference)**: Update references to note BIP 360 v0.13.0 (`bitcoin/bips@c1adae92`, 2026-12-04/09), which restored normal script execution for depth-0 (`m = 0`) trees at consensus while keeping wallet policy discouragement.

## 6. Review Notes

- Branch: `docs/rl-lifecycle-bip-draft` (based on `main` `7d97597`).
- Every external claim about BIP 360, BIP 361, Seed-Lifting (`bitcoin-dev` April 2026, EIP-8425), and NIST FIPS 204/205 is grounded in `.trellis/tasks/12-09-p0-english-specs-corrections/research/external-facts.md`, with explicit `[CITATION NEEDED]` markers preserved where primary sources remain unpinned (the ~1.7M BTC dormant estimate and the 2023 seed-lifting paper).

## 7. Next Steps

- Review PR `docs/rl-lifecycle-bip-draft` -> `main` (unmerged).
- After internal review and Sprint 3′ (`r3-inquisition-deployment`) reference implementation + test vectors, circulate alongside `docs/outreach/delving-design-note.md` on Delving Bitcoin for pre-BIP feedback before requesting a BIP number.
