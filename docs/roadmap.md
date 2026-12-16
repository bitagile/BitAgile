# BitAgile Roadmap — Revision 1: Adoption-Oriented MVP

- **Status**: Accepted by the project owner, 2026-12-09
- **Updated**: 2026-12-16 (Sprints 1, 3′, and 4′, Tracks L, M & P, [ADR 0002](./adr/0002-p2mr-leaf-version-renumbering.md) v0.3.1, ARMv8 `+sha2`, live 3-node Docker Signet reproduction, and Spec 05 seed-ownership attestation CLI merged on `main`)
- **Supersedes**: the 12-week sprint plan in Spec 04 §4 (v0.2.0), which now points here
- **Related**: `docs/specs/00`–`05` (`Draft v0.3.1`; Spec 03 is research, Spec 05 is off-chain seed-ownership attestation); Trellis tasks listed in §6

## 1. Why the roadmap changed

The MVP exists to **drive activation**. A private demo isn't the goal.

1. **Nobody can migrate before activation.** Under BIP-360, P2MR outputs are anyone-can-spend for unupgraded nodes until the soft fork activates, and Spec 01 forbids creating them on mainnet before then. Before activation, the MVP is valuable only as evidence: it shows developers, miners, and economic nodes that the design is feasible, safe, and affordable. That evidence is what moves activation forward.
2. **Evidence must be reproducible by others.** A patch on a private regtest network convinces no one. The ecosystem evaluates soft-fork proposals on Bitcoin Inquisition (signet). BIP 54 was deployed there in Inquisition 29.2, for example. As of the latest information found (2026-12-09), BIP-360 has **not** been deployed on Inquisition. A developer has reported a regtest implementation of BIP-360 in Bitcoin Core (Delving Bitcoin, July 2026), and an Inquisition port was suggested as a next step. Bringing BIP-360 to Inquisition is an open, high-credibility contribution.
3. **The ecosystem won't adopt one big package.** BitAgile must be split into components that can be adopted separately. If one component is dropped, as `0xc6` was after Phase 1, or if the community absorbs a component into another proposal, the rest still ships.
4. **Migration is a UX problem.** Most of the work in "getting everyone to migrate" is tooling: knowing what's exposed, then moving it after activation. That tooling is also the project's first revenue line (§5).

## 2. Components, each adoptable on its own

| Component | What it is | Useful even if… | Venue |
| :--- | :--- | :--- | :--- |
| **C1 — P2MR wallet SDK** | Rust crates: BIP-360-conformant P2MR construction, control blocks, Bech32m, BIP-32 derivation; plus the BitAgile multi-assumption profile | …BitAgile's own leaf versions are never adopted (plain BIP-360 profile) | crates.io, wallet vendors |
| **C2 — Suite Lifecycle BIP** | The `S0/S1/S2` state machine, drain-only rule, dual-speed activation, and canary challenge, written as a standalone BIP draft that generalizes BIP-361 | …the BitAgile leaves are rejected (it applies to any suite, including secp256k1) | bitcoin-dev, Delving Bitcoin, BIPs repo |
| **C3 — Migration tooling** | (a) exposure scanner: which coins have exposed public keys; (b) post-activation sweep to P2MR | …the design is adopted under another name (it works with any P2MR-based migration) | custodians, wallets (commercial) |
| **C4 — Inquisition deployment** | (a) BIP-360 on Bitcoin Inquisition (upstream-first); (b) BitAgile leaf versions and lifecycle rules on top | (a) helps BIP-360 whether or not (b) is accepted | Bitcoin Inquisition signet |
| **C5 — Research track + seed-ownership attestation** | (a) Research: a fixed-shape proof verifier that could one day back a reserved `0xc6` leaf (Spec 03); not part of the v1 proposal. (b) Product: off-chain proof-of-seed-ownership attestations built on the Phase 1 Seed-Lifting relation | …no proof verifier is ever activated: (b) needs no soft fork | (a) research only; (b) custodians, wallets (commercial) |

## 3. Revised phase plan

Each gate is a pass/fail condition. Claude reviews each task's handoff, and the project owner decides at each gate.

| Phase | Deliverables | Components | Gate to proceed |
| :--- | :--- | :--- | :--- |
| **Phase 0** ✅ | English v0.2.0 specs, corrections, Delving design-note draft | — | Done (commit `8277838`) |
| **Phase 1** ✅ | STARK feasibility spike (P1a–P1d): measurements, verifier ADR, go/no-go memo | C5 | Done: NO-GO on chain for both questions; GO off chain for seed ownership ([memo](../research/stark-spike/README.md), [ADR 0001](./adr/0001-stark-verifier-architecture.md)) |
| **Sprint 1** ✅ | Wallet core, narrow scope: Schnorr (`0xc0`), ML-DSA-44 (`0xc8`), SLH-DSA-SHA2-128s (`0xca`) with hardware SHA-2 acceleration (s1a–s1c), plus **BIP-360 conformance and a plain-BIP-360 profile (s1d)** | C1 | Merged on `main` (PR #43); BIP-360 reference vectors & cross-platform CI passing |
| **Track L** ✅ (draft ready) | Suite Lifecycle BIP draft (`docs/bips/`) | C2 | Merged on `main` (PR #43); posting to Delving / bitcoin-dev gated on owner |
| **Track M** ✅ | Exposure scanner CLI (`tools/exposure-scanner`) | C3a | Merged on `main` (PR #43); works offline against Bitcoin Core RPC & validated on fixtures |
| **Sprint 3′** ✅ (local/repro ready) | Inquisition research, BIP-360 port (`0001`), and BitAgile FFI/lifecycle rules (`0002`, `0003`) on Bitcoin Inquisition 29.x | C4 | Merged on `main` (PR #43 + PR #46); upstream Inquisition PR gated on owner |
| ~~**Sprint 2**~~ (cancelled) | ~~`stark-crypto-vm`~~. Cancelled by the Phase 1 NO-GO. No `crates/stark-crypto-vm`; research code stays in `research/stark-spike/` | — | — |
| **Track R** (optional research, C5a) | One fixed-shape measurement: a real signature-verification (or seed-rescue C1) AIR at trace width ≤ 64, SHA-256 commitments, zero-copy verifier | C5a | Measured against all the ADR 0001 limits (65,536 B, 4 ms, 4 MiB, standard hash, provable soundness, reproducible key). Only a pass reopens `0xc6` |
| **Track P** ✅ (spec, Metal bench & CLI merged) | Seed-ownership attestation: (1) C1 proving measured on Apple M4 Pro Metal (`149.27 s` cold / `77.53 s` warm prove, `11.14–12.28 ms` verify, `223,402 B` proof, `results.csv` row 43); (2) `bitagile.seed-attest.v1` spec ([Spec 05](./specs/05-seed-ownership-attestation.md)) and reference `host attest` / `verify-attest` CLI | C5b | Merged on `main` (PR #48 + PR #49); standalone verifier binary & custody/PoR pilot validation next |
| **Sprint 4′** ✅ (local Docker verified; VPS/outreach gated) | Public signet demo: three consecutive simulated breaks with no address change; benchmark report; one-command Docker 3-node repro kit (`scripts/reproduce_signet_demo.sh --local`) | C1–C4 | End-to-end 3-node Docker Signet & 4-epoch chaos drill PASS on `main` (PR #46); public VPS & Delving post gated on owner |
| **Later** | Post-activation sweep tool (C3b); hardware wallet and HSM integrations; FN-DSA and SHRINCS/SHRIMPS once their standards are final | C1, C3 | Depends on BIP-360 progress |

Changes from Spec 04 v0.2.0:
- The private-regtest Bitcoin Core patch (`bitcoin-core-hook/`, < 600 lines) is replaced by Inquisition deployments (C4).
- The chaos drill moves from regtest to public signet.
- Sprint 2 was conditional on Phase 1 and is now cancelled (2026-12-11).
- New items: s1d, Track L, Track M, and (after Phase 1) Track R and Track P.

## 4. Sequencing

```text
Phase 1 (P1a,P1c ─► P1b ─► P1d) ✅ NO-GO on chain ─┬─► Track P (C5b: laptop C1 run, attestation format)
                                                 └─► Track R (C5a, optional research)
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
| Proof-of-seed-ownership attestations (off-chain) | C5b (Track P), on the Phase 1 C1 relation | Ready for pilot validation (Track P merged in PR #48–#49). Measured C1 proving: `5.05 s` on L4 GPU, `149.27 s` cold / `77.53 s` warm on Apple M4 Pro Metal (`11.14–12.28 ms` verify, `223,402 B` proof). MPC/multisig custody needs a different relation |
| Enterprise SDK, HSM and hardware-wallet integration, support (open-core) | C1 | Grows with BIP-360 progress |
| Grants (non-dilutive runway) | C2 + C4 public work | Track L posting + Sprint 3′ |

The protocol work (C2, C4) is a public good and is never monetized directly: no token, no protocol fees, no patents.

## 6. Trellis task map

| Task | Component | Status |
| :--- | :--- | :--- |
| `12-09-p1-stark-feasibility-spike` (P1a–P1d) | C5 | Done; P1d ADR and memo delivered, merged on `main` |
| `12-09-sprint1-primitives-p2mr-wallet` (s1a–s1c) | C1 | Done; merged on `main` (PR #43, upgraded to v0.3.1 + ARMv8 `+sha2`) |
| `12-09-s1d-bip360-conformance` | C1 | Done; merged on `main` (PR #43) |
| `12-09-adoption-mvp-roadmap` (parent) | — | Owns this document |
| ├─ `12-09-rl-lifecycle-bip-draft` | C2 | Done (draft merged on `main`, PR #43; external posting gated on owner) |
| ├─ `12-09-rm-exposure-scanner-cli` | C3a | Done; merged on `main` (PR #43) |
| ├─ `12-09-r3-inquisition-research` | C4 | Done; merged on `main` (PR #43) |
| ├─ `12-09-r3-inquisition-deployment` | C4 | Done locally & on `main` (PR #43 + PR #46; upstream Inquisition PR gated on owner) |
| ├─ `12-09-rd1-exposure-dataset-pipeline` | Influence flagship ([`influence-plan.md`](./influence-plan.md) §3) | Done; merged on `main` (PR #43) |
| └─ `12-09-rd2-exposure-dashboard-site` | Influence flagship | Done; merged on `main` (PR #43; synthetic fixture) |
| `12-13-sprint4-public-signet-demo` (parent) | C1–C4 | Local 3-node Docker repro & chaos drill merged on `main` (PR #43 + PR #46); public VPS & outreach gated on owner |
| ├─ `12-13-s4a-signet-runtime-packaging` | C4 | Done; merged on `main` (PR #43 + PR #46; 3-stage `Dockerfile.signet` + `src/init.cpp` CLI wiring verified) |
| ├─ `12-13-s4b-chaos-drill-and-benchmarks` | C1, C2, C4 | Done; merged on `main` (PR #43; 4-epoch chaos drill & `WU`/`VCU` benchmarks verified) |
| ├─ `12-13-s4c-public-signet-and-repro-kit` | C4 | Local 3-node Docker repro verified & merged (PR #46); public Signet VPS launch gated on owner |
| └─ `12-13-s4d-vectors-and-delving-post` | C1–C4 | Vectors & drafts merged on `main` (PR #43); external posting gated on owner |

## 7. Risks

- **A competing output design.** On the mailing list, a P2TRv2 design is being argued as an alternative to P2MR. C2 (the lifecycle rules) and C3 (the tooling) are written to stay useful under either outcome. C1 and C4 are tied to P2MR.
- **The Inquisition maintainer decides what gets merged.** A BIP-360 deployment PR may not be accepted. Fallback: run a public BitAgile signet with published node binaries.
- **Phase 1 NO-GO (realized).** `0xc6` is out of the v1 proposal. C1–C4 are not affected. The cost is a wider I4 exception: exposed-key outputs not migrated before S2 are frozen, and only a future rescue fork could restore a path for the HD-derived ones (Spec 00, I4; Spec 02 §3.4).
- **MPC/multisig custody.** These setups have no single seed, which limits seed-ownership attestations (see §5).

## References

- Bitcoin Inquisition 29.2 / BIP 54 on signet: https://groups.google.com/g/bitcoindev/c/wOVjJoLDWfA
- BIP-360 regtest implementation report (Delving Bitcoin, July 2026): https://delvingbitcoin.org/t/bip-360-p2mr-implemented-in-bitcoin-core-on-regtest-vector-results-measurements-spec-feedback/2751
- P2MR privacy-incentives thread (P2TRv2 alternative): https://groups.google.com/g/bitcoindev/c/p8AVEmAtWdA
