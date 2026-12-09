# Phase 0: English-first specs and design corrections

## Goal

Make English the authoritative language of the BitAgile protocol specs, and fix the design problems found in the 2026-12-09 feasibility review. Do this before any crate code is written, so that Sprint 1 builds against correct, reviewable specs and the project can be shown to the Bitcoin developer community (Delving Bitcoin, grant reviewers).

## Background

- `README.md` and `docs/specs/00`–`04` are currently written in Chinese. Trellis PRDs are already in English.
- The review found overclaims, internal contradictions, and BIP-360 incompatibilities (listed under R2 below). Sprint 1 child tasks (`s1a`/`s1b`) would encode some of these errors in code, such as the leaf hash tag and SHAKE-based keygen.

## Requirements

### R1 — English-first documentation
- R1.1 Translate `README.md` and `docs/specs/00`–`04` into English. The English files become the authoritative versions, kept at the same paths.
- R1.2 Keep identifiers, byte layouts, constants, and tables semantically identical unless R2 explicitly changes them.
- R1.3 The Chinese originals stay available in git history. A maintained Chinese translation is out of scope.

### R2 — Design corrections (each one must show up as a concrete spec edit)
- R2.1 **"Forkless" framing.** Replace "forkless / zero consensus change" with an accurate statement: one initial soft fork (P2MR leaf versions, `OP_CHECKAGILESIG`, `OP_STARK_VERIFY`, the lifecycle state machine), after which new algorithms can be added without further forks. Add an explicit list of what each S0→S1→S2 transition requires at the consensus level.
- R2.2 **Invariant I4 consistency.** **Decision (user, 2026-12-09): keep the freeze as an explicit I4 exception.** Restate I4 in Spec 00 so that non-HD, randomly generated outputs whose public key is already exposed and has no hash-preimage upstream (chiefly early P2PK), and that aren't migrated through Commit-Delay-Reveal before S2, are frozen. Give the reason: otherwise they stay quantum-forgeable, which harms every holder through fungibility. Spec 02 §3 must cross-reference the exception, and no other text may claim "never confiscates" without that qualification.
- R2.3 **VCU budget contradiction.** Spec 02 §4 says a full block verifies in under 400 ms, but its table allows 200 STARK proofs at 2–4 ms each (400–800 ms). Make the budget, the per-op costs, and the claimed bound consistent. Mark every number that hasn't been measured as `[UNMEASURED — Phase 1]`.
- R2.4 **BIP-360 compatibility.** Match BIP-360 P2MR leaf hashing, tagged-hash tags, and the control-block format exactly. BitAgile adds things only through the leaf-version registry. Remove the `TapLeaf/BitAgile` divergence, or rename the "compatible" claim to say it's a variant.
- R2.5 **Deterministic keygen.** Spec 01 §3.2: use standardized seed-based keygen where it exists (ML-DSA `KeyGen_internal(ξ)`, SLH-DSA seed inputs). For FN-DSA, pin one reference algorithm and implementation, and keep the domain-separated derivation only for producing the 32-byte seed.
- R2.6 **Tree layout.** Fix Spec 01 §3.3, which describes three leaves but draws four. Define the default tree precisely: leaves, depths, and control-block sizes.
- R2.7 **Universal verifier honesty.** Spec 03 §2/§3 must state what a fixed verifier actually has to take in to check arbitrary AIRs: a zkVM program hash, or circuits restricted to one fixed shape. Mark the choice as `[DECIDED IN PHASE 1]`.
- R2.8 **Unmeasured performance claims.** Tag every size and time claim in Spec 03 §4 (≤150 B/input, 22.5 B/input, 28–38 KB per 32 sigs) and Spec 01 §2 (SHRINCS/SHRIMPS sizes) as `[UNMEASURED]` or `[CITATION NEEDED]` until it has a source.
- R2.9 **Prior art.** Add a section to Spec 00 covering BIP-360, BIP-361, SHRINCS/SHRIMPS, existing seed-ownership ZK proof demos, Project Eleven, Bitcoin Inquisition, and the OP_CAT/STARK verification discussions. Verify the current status of each against primary sources at the time of writing.

### R3 — Outreach draft
- R3.1 Draft an English design note (≤ 1,500 words) for Delving Bitcoin at `docs/outreach/delving-design-note.md`. It should cover the lifecycle state machine, the orthogonality invariant, P2MR multi-leaf, and open questions. Posting it is the user's decision and is out of scope for this task.

## Acceptance Criteria

- [ ] `README.md` and `docs/specs/00`–`04` are in English. No Chinese prose remains, apart from proper nouns if any.
- [ ] Each of R2.1–R2.9 maps to an identifiable diff hunk. A checklist in this task's notes links each item to its spec section.
- [ ] No spec contains the unqualified claims "forkless", "zero consensus change", or "compatible with BIP-360" unless they are true as written.
- [ ] Every quantitative performance or size claim either cites a source or carries an `[UNMEASURED]` / `[CITATION NEEDED]` tag.
- [ ] The Spec 02 VCU table and the block-time bound are arithmetically consistent.
- [ ] `docs/outreach/delving-design-note.md` exists and is ≤ 1,500 words.
- [ ] The Sprint 1 PRDs (`s1a`, `s1b`) are checked against the corrected specs. Any requirement that changes (leaf tag, keygen) is updated or flagged.

## Out of Scope

- Rust code, benchmarks (Phase 1), and posting externally.
- Rewriting the protocol's core design beyond R2.

## Ordering

- Must finish before Sprint 1 (`12-09-sprint1-primitives-p2mr-wallet`) starts implementation.
- Can run in parallel with Phase 1 (`12-09-p1-stark-feasibility-spike`). Phase 1 results later replace the `[UNMEASURED]` tags.

## Completion notes (2026-12-09)

- R1 and R2 mapping: see `research/r2-checklist-a.md` (README, Spec 00, Spec 01) and `research/r2-checklist-b.md` (Specs 02–04).
- Reconciliation edits made by the main session after both sub-agents finished:
  - Spec 01: the `0xc6` row now points to Spec 03 §4 instead of the unsupported ≤150 B figure; `account_pubkey_hash` was renamed to `account_pk_hash`; added a rule that unknown `alg_tag` values behave like `OP_SUCCESSx`.
  - Spec 04 §3.2: `StarkVirtualized` no longer counts as a separate hardness assumption.
- Sprint 1 artifacts realigned to v0.2.0 specs (s1a, s1b, s1c, parent): BIP-360 `TapLeaf` tag, parity bit = 1, m ≥ 1, standard BIP-32 `CKDpriv`, seed-based standardized keygen, 36-byte leaves, 60 VCU for SHRIMPS, and the root workspace excludes `research/`.
- `.trellis/spec/backend` guidelines updated: `TapLeaf` tag constant, VCU table.
- Open items carried forward: choose the pinned FN-DSA implementation; SHRINCS/SHRIMPS keygen is pending its BIP; collisions on `device_slot_id` (Spec 01 §4); `[CITATION NEEDED]` for the 2023 seed-lifting paper and the P2PK supply figure.
