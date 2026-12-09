# BitAgile Roadmap — Revision 1: Adoption-Oriented MVP

- **Status**: Accepted by the project owner, 2026-12-09
- **Supersedes**: the 12-week sprint plan in Spec 04 §4 (v0.2.0), which now points here
- **Related**: `docs/specs/00`–`04` (v0.2.0); Trellis tasks listed in §6

## 1. Why the roadmap changed

The MVP exists to **drive activation**. A private demo isn't the goal.

1. **Nobody can migrate before activation.** Under BIP-360, P2MR outputs are anyone-can-spend for unupgraded nodes until the soft fork activates, and Spec 01 forbids creating them on mainnet before then. Before activation, the MVP is valuable only as evidence: it shows developers, miners, and economic nodes that the design is feasible, safe, and affordable. That evidence is what moves activation forward.
2. **Evidence must be reproducible by others.** A patch on a private regtest network convinces no one. The ecosystem evaluates soft-fork proposals on Bitcoin Inquisition (signet). BIP 54 was deployed there in Inquisition 29.2, for example. As of the latest information found (2026-12-09), BIP-360 has **not** been deployed on Inquisition. A developer has reported a regtest implementation of BIP-360 in Bitcoin Core (Delving Bitcoin, July 2026), and an Inquisition port was suggested as a next step. Bringing BIP-360 to Inquisition is an open, high-credibility contribution.
3. **The ecosystem won't adopt one big package.** BitAgile must be split into components that can be adopted separately. If one component is rejected, for example `0xc6`, or if the community absorbs a component into another proposal, the rest still ships.
4. **Migration is a UX problem.** Most of the work in "getting everyone to migrate" is tooling: knowing what's exposed, then moving it after activation. That tooling is also the project's first revenue line (§5).

## 2. Components, each adoptable on its own

| Component | What it is | Useful even if… | Venue |
| :--- | :--- | :--- | :--- |
| **C1 — P2MR wallet SDK** | Rust crates: BIP-360-conformant P2MR construction, control blocks, Bech32m, BIP-32 derivation; plus the BitAgile multi-assumption profile | …BitAgile's own leaf versions are never adopted (plain BIP-360 profile) | crates.io, wallet vendors |
| **C2 — Suite Lifecycle BIP** | The `S0/S1/S2` state machine, drain-only rule, dual-speed activation, and canary challenge, written as a standalone BIP draft that generalizes BIP-361 | …`0xc6` and the BitAgile leaves are rejected (it applies to any suite, including secp256k1) | bitcoin-dev, Delving Bitcoin, BIPs repo |
| **C3 — Migration tooling** | (a) exposure scanner: which coins have exposed public keys; (b) post-activation sweep to P2MR | …the design is adopted under another name (it works with any P2MR-based migration) | custodians, wallets (commercial) |
| **C4 — Inquisition deployment** | (a) BIP-360 on Bitcoin Inquisition (upstream-first); (b) BitAgile leaf versions and lifecycle rules on top | (a) helps BIP-360 whether or not (b) is accepted | Bitcoin Inquisition signet |
| **C5 — `0xc6` proof-verifier leaf** | STARK verifier, Algorithm-as-AIR, Seed-Lifting rescue | Optional. Only if Phase 1 returns GO | Later BIP, after C2 |

## 3. Revised phase plan

Each gate is a pass/fail condition. Claude reviews each task's handoff, and the project owner decides at each gate.

| Phase | Deliverables | Components | Gate to proceed |
| :--- | :--- | :--- | :--- |
| **Phase 0** ✅ | English v0.2.0 specs, corrections, Delving design-note draft | — | Done (commit `8277838`) |
| **Phase 1** | STARK feasibility spike (P1a–P1d): measurements, verifier ADR, go/no-go memo | C5 | Memo verdicts. NO-GO moves C5 to future work; nothing else is blocked |
| **Sprint 1** | Wallet core, narrow scope: Schnorr, ML-DSA-44, SLH-DSA-SHA2-128s (s1a–s1c), plus **BIP-360 conformance and a plain-BIP-360 profile (s1d)** | C1 | Gates in the s1a–s1d PRDs; s1d must pass the BIP-360 reference vectors |
| **Track L** (parallel) | Suite Lifecycle BIP draft | C2 | Owner approves posting to Delving / bitcoin-dev |
| **Track M** (parallel) | Exposure scanner CLI | C3a | Works offline against Bitcoin Core RPC; validated on known fixtures |
| **Sprint 3′** (replaces the old Sprint 3) | Inquisition research, then a BIP-360 port to Inquisition, then BitAgile leaf versions and lifecycle rules as an Inquisition deployment | C4 | (a) BIP-360 deployment PR opened upstream to Bitcoin Inquisition; (b) BitAgile rules running on a signet node we control |
| **Sprint 2** (conditional) | `stark-crypto-vm` per the Phase 1 ADR | C5 | Only after a Phase 1 GO |
| **Sprint 4′** | Public signet demo: three consecutive simulated breaks with no address change; benchmark report; Delving post with reproducible steps | C1–C4 | Third parties can reproduce the demo from published instructions |
| **Later** | Post-activation sweep tool (C3b); hardware wallet and HSM integrations; FN-DSA and SHRINCS/SHRIMPS once their standards are final | C1, C3 | Depends on BIP-360 progress |

Changes from Spec 04 v0.2.0:
- The private-regtest Bitcoin Core patch (`bitcoin-core-hook/`, < 600 lines) is replaced by Inquisition deployments (C4).
- The chaos drill moves from regtest to public signet.
- Sprint 2 becomes conditional on Phase 1.
- Three items are new: s1d, Track L, and Track M.

## 4. Sequencing

```text
Phase 1 (P1a,P1c ─► P1b ─► P1d) ─────────────────────────────► [GO?] ─► Sprint 2 (C5)
Sprint 1 (s1a ─► s1b ─► s1c, s1d) ─┐
Track L (lifecycle BIP draft) ─────┼─► Sprint 3′ (C4a ─► C4b) ─► Sprint 4′ (public signet demo)
Track M (exposure scanner) ────────┘
Inquisition research ──────────────┘
```

Tracks L and M and the Inquisition research can start immediately and in parallel. None of them depends on the Rust wallet core.

## 5. How this maps to the business model

| Revenue line | Built on | Earliest |
| :--- | :--- | :--- |
| Quantum-risk assessment and migration planning for custodians, ETF issuers, and treasuries | C3a exposure scanner | After Track M |
| Proof-of-seed-ownership attestations (off-chain) | C5 / Phase 1 P1b | Only if P1b shows practical proving time; MPC/multisig custody needs a different relation |
| Enterprise SDK, HSM and hardware-wallet integration, support (open-core) | C1 | Grows with BIP-360 progress |
| Grants (non-dilutive runway) | C2 + C4 public work | Track L posting + Sprint 3′ |

The protocol work (C2, C4) is a public good and is never monetized directly: no token, no protocol fees, no patents.

## 6. Trellis task map

| Task | Component | Status |
| :--- | :--- | :--- |
| `12-09-p1-stark-feasibility-spike` (P1a–P1d) | C5 | Ready for Gemini |
| `12-09-sprint1-primitives-p2mr-wallet` (s1a–s1c) | C1 | Ready for Gemini |
| `12-09-s1d-bip360-conformance` | C1 | After s1b |
| `12-09-adoption-mvp-roadmap` (parent) | — | Owns this document |
| ├─ `12-09-rl-lifecycle-bip-draft` | C2 | Ready for Gemini |
| ├─ `12-09-rm-exposure-scanner-cli` | C3a | Ready for Gemini |
| ├─ `12-09-r3-inquisition-research` | C4 | Ready for Gemini |
| ├─ `12-09-r3-inquisition-deployment` | C4 | Placeholder; planned after the research task and Sprint 1 |
| ├─ `12-09-rd1-exposure-dataset-pipeline` | Influence flagship ([`influence-plan.md`](./influence-plan.md) §3) | After Track M |
| └─ `12-09-rd2-exposure-dashboard-site` | Influence flagship | Ready for Gemini (synthetic fixture) |

## 7. Risks

- **A competing output design.** On the mailing list, a P2TRv2 design is being argued as an alternative to P2MR. C2 (the lifecycle rules) and C3 (the tooling) are written to stay useful under either outcome. C1 and C4 are tied to P2MR.
- **The Inquisition maintainer decides what gets merged.** A BIP-360 deployment PR may not be accepted. Fallback: run a public BitAgile signet with published node binaries.
- **Phase 1 NO-GO.** C5 is dropped. C1–C4 are not affected.
- **MPC/multisig custody.** These setups have no single seed, which limits seed-ownership attestations (see §5).

## References

- Bitcoin Inquisition 29.2 / BIP 54 on signet: https://groups.google.com/g/bitcoindev/c/wOVjJoLDWfA
- BIP-360 regtest implementation report (Delving Bitcoin, July 2026): https://delvingbitcoin.org/t/bip-360-p2mr-implemented-in-bitcoin-core-on-regtest-vector-results-measurements-spec-feedback/2751
- P2MR privacy-incentives thread (P2TRv2 alternative): https://groups.google.com/g/bitcoindev/c/p8AVEmAtWdA
