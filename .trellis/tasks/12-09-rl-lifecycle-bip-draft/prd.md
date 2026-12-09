# Track L: standalone Suite Lifecycle BIP draft (S0/S1/S2)

## Goal

Write component C2 (`docs/roadmap.md` §2) as a standalone BIP draft in the format of the bitcoin/bips repository. The draft specifies a suite-generic lifecycle for retiring signature algorithms:
- states `S0` Active, `S1` Drain-only isolation, `S2` Bare-signature disablement;
- the drain-only output rule;
- dual-speed activation (scheduled sunset plus canary fast-track);
- the rescue-path requirement and the explicit exception for outputs that have no rescue path.

It must stand on its own. A reviewer should be able to evaluate it without reading the rest of BitAgile, and it must apply to secp256k1 (generalizing BIP-361) as well as to any future post-quantum suite.

## Read first

- `docs/specs/02-lifecycle-circuit-breaker.md` (v0.2.0), the normative source. Use all of it.
- `docs/specs/00-architecture-overview.md`: I4 and its exception, §2.1 (what requires consensus changes), and the prior-art section.
- `.trellis/tasks/12-09-p0-english-specs-corrections/research/external-facts.md`: facts about BIP-360 and BIP-361, with sources.
- `docs/outreach/delving-design-note.md`: the tone and the open questions.

## Allowed paths

- `docs/bips/bip-suite-lifecycle.mediawiki` (new)
- `docs/bips/README.md` (new; one paragraph explaining that these drafts are unnumbered and not submitted)
- `.trellis/tasks/12-09-rl-lifecycle-bip-draft/handoff.md`

## Requirements

- R1 **Format.** Use the BIP 3 / BIP 2 preamble style used in bitcoin/bips (`BIP: ?`, Layer: Consensus (soft fork), Title, Authors: `TBD`, Status: Draft, Type: Specification, Assigned: `?`, License: BSD-3-Clause, Requires: 360). Sections: Abstract, Motivation, Specification, Rationale, Backwards Compatibility, Deployment, Reference Implementation (state "to be provided; see BitAgile Sprint 3′"), Test Vectors (state "TBD"), Related Work, Acknowledgements, References.
- R2 **Suite-generic.**
  - Define a *suite* abstractly: a set of spending conditions identified by output type and/or P2MR leaf version and algorithm tag.
  - Define how a suite is registered with a lifecycle state, and how consensus rules look up a spend's suite.
  - Work through two examples: secp256k1 across all legacy output types plus `0xc0`, and a hypothetical lattice suite.
- R3 **Normative rules.** Write out exactly:
  - the input and output validation rules for each state, taken from Spec 02 §2.1;
  - which transitions are allowed (S0→S1, S1→S2, S0→S2 by fast-track only; no reverse transitions);
  - the drain-only rule: every non-`OP_RETURN` output of a transaction with any `S1` input must be witness v2 or higher;
  - the `S2` rescue-path requirement.
  Use RFC 2119 keywords.
- R4 **Dual-speed activation.**
  - Scheduled sunset: version bits, then fixed windows. Spec 02 gives example parameters; label them as examples.
  - Canary fast-track: specify what the activation fork commits to for each suite, what counts as a valid canary solution on chain, and the buffer period.
  - In the Rationale section, spell out the open design risks: canary griefing, someone holding a solution back on purpose, and false triggers.
- R5 **Exception for outputs with no rescue path.** State the P2PK freeze exception exactly as Spec 00 I4 and Spec 02 §3.4 do. Give the rationale. Note that BIP-361 also excludes P2PK and defers it to the "Hourglass" proposal.
- R6 **Relationship to BIP-361.** Map BIP-361 Phase A to S1 and Phase B to S2 with rescue. State what this draft adds: it is suite-generic, it can be reused for any future suite, and it adds the canary fast-track. Make clear that it could serve as a framework BIP-361 is expressed in, not as a competitor.
- R7 **No dependence on `0xc6`.** Seed-Lifting must appear only as one possible rescue mechanism, with prior-art citations. The lifecycle rules must not require `OP_STARK_VERIFY`.
- R8 **Differences from Spec 02.** Add a closing section, outside the BIP body or as an HTML comment at the end, listing every place the draft intentionally deviates from Spec 02 v0.2.0, each with a reason.

## Acceptance Criteria

- [ ] The file exists with the full preamble and every R1 section.
- [ ] R3's rules are complete enough that someone could write validation code from them alone: every state × input/output combination is defined.
- [ ] No normative rule references `OP_STARK_VERIFY` or `0xc6`.
- [ ] Every factual claim about other BIPs cites a source from `external-facts.md`.
- [ ] Length is about 1,500–4,000 words, excluding references.
- [ ] `handoff.md` contains all 7 sections.

## Out of Scope

- Submitting or posting the draft, changing Spec 02 (list proposed changes in the handoff instead), and the reference implementation.
