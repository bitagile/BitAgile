# Sprint 3′ research: Bitcoin Inquisition and port plan

## Goal

Gather the facts needed to plan component C4 (`docs/roadmap.md` §2), and write a concrete port plan. C4 has two parts:
- (a) port BIP-360 to Bitcoin Inquisition as an upstream contribution;
- (b) add the BitAgile leaf versions and lifecycle rules on top.

This is a **research task. It produces no product code.**

## Known starting points (2026-12-09; verify each one, they may be stale)

- Bitcoin Inquisition is a Bitcoin Core fork for testing soft forks on signet. Release 29.2 activated BIP 54 on Inquisition signet: https://groups.google.com/g/bitcoindev/c/wOVjJoLDWfA
- A regtest implementation of BIP-360 in Bitcoin Core has been reported, including vector results, measurements, and feedback on the spec. Its author suggested Inquisition as a next step: https://delvingbitcoin.org/t/bip-360-p2mr-implemented-in-bitcoin-core-on-regtest-vector-results-measurements-spec-feedback/2751
- BIP-360 is a Draft, version 0.12.1 (2026-07-24), at https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki. Check it for a reference implementation and test vectors.
- A competing design (P2TRv2) is being argued for: https://groups.google.com/g/bitcoindev/c/p8AVEmAtWdA

## Allowed paths

- `research/inquisition/` (new): reports and notes only. Shallow clones of external repos go into an ignored folder, `research/inquisition/.ext/`, with a `.gitignore` entry.
- `.trellis/tasks/12-09-r3-inquisition-research/handoff.md`

## Questions to answer, with a source link for every answer

1. **Inquisition status**: the latest release and branch, and which deployments are active, defined, or retired. How does the deployment framework (heretical deployments, signet activation parameters) define a new soft fork? Name the specific files and classes.
2. **Contribution process**: how the maintainer(s) decide to merge a deployment, what past deployment PRs looked like (link 2–3 examples with their size and review history), and what's required, such as a BIP number, test vectors, or functional tests.
3. **BIP-360 implementations**: is there public code (the Delving regtest implementation or any other)? Record the license, the base version, the size of the diff, how it's tested, and whether BIP-360 has published test vectors. Is anyone already porting BIP-360 to Inquisition? Check open PRs and issues.
4. **Porting effort for (a)**: estimate the diff to bring a BIP-360 implementation onto the current Inquisition branch, listing the files touched (interpreter, script flags, deployment params, descriptors/wallet if needed, functional tests). Say how confident the estimate is.
5. **Design for (b)**: how would the BitAgile rules plug in? Cover:
   - leaf versions `0xc2`/`0xc4` with `OP_CHECKAGILESIG`, whose verification calls the Rust crates through a C FFI;
   - the lifecycle state, as deployment-controlled parameters per suite;
   - the S1 drain-only output rule, which is a transaction-level rule outside the script interpreter;
   - the VCU budget, which has a block-level accounting point;
   - linking a Rust static library into Inquisition's build system (CMake), with existing precedents if any.
6. **Risks and alternatives**: what if the maintainers won't merge (b)? Lay out the fallback, a separate public "BitAgile signet" with published binaries, and what it costs: hosting, a signet challenge key, and faucets.

## Deliverables

- `research/inquisition/report.md`, answering questions 1–6 with links.
- `research/inquisition/port-plan.md`, an ordered step plan for (a) and (b), with an effort estimate per step and the acceptance tests for each. Claude will turn this into `r3-inquisition-deployment`'s `implement.md`.

## Acceptance Criteria

- [ ] Every one of the 6 questions has an answer with at least one primary-source link, or an explicit "not found" naming the places searched.
- [ ] The port plan covers both (a) and (b), and each step has an acceptance test.
- [ ] No product code is written, and only allowed paths are changed.
- [ ] `handoff.md` contains all 7 sections.
