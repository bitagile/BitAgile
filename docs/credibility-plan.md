# BitAgile Credibility Plan

- **Status**: Approved by the project owner, 2026-12-09 (all decisions in §6 and §7 accepted as recommended). **M0 complete** (2026-12-09)
- **Related**: [`roadmap.md`](./roadmap.md) (Revision 1), [`influence-plan.md`](./influence-plan.md) (expands W5/W6), [`outreach/delving-design-note.md`](./outreach/delving-design-note.md)

## 1. Why credibility comes first

BitAgile can't succeed by marketing. Its components (roadmap §2) are adopted only if Bitcoin protocol developers, reviewers, and the Bitcoin Inquisition maintainers judge the work to be sound, neutral, and in good faith. This community has rejected many "quantum-safe Bitcoin" efforts that arrived with a token, a fork, or hype. Each item below either produces evidence other people can check or removes a reason for them to distrust the project.

## 2. Principles (public commitments)

Approved by the project owner on 2026-12-09 and published in `README.md` (Project Pledges).

1. **No token, no fork, no protocol fees, no patents.** BitAgile is an upgrade proposal for Bitcoin, not a new coin.
2. **Upstream first.** Contribute to existing proposals (BIP-360, BIP-361) before advancing our own, and credit prior art explicitly.
3. **Everything reproducible.** Every claim ships with code, test vectors, or a measurement that a third party can re-run. Unmeasured numbers stay tagged.
4. **Neutral and open.** Use permissive licenses and an open contribution process. Disclose all funding sources. Protocol work is kept separate from any commercial offering (§6).
5. **Review before promotion.** Nothing gets announced until it is reviewable, and the project responds to criticism in public.

## 3. Workstreams

| # | Workstream | Concrete deliverables | Linked tasks |
| :--- | :--- | :--- | :--- |
| W1 | **Upstream contribution** | Port BIP-360 to Bitcoin Inquisition and open an upstream PR. Contribute test vectors and spec feedback to BIP-360. Give at least 5 substantive reviews on BIP-360/361 and related PRs before asking anyone to review BitAgile. | `r3-inquisition-research`, `r3-inquisition-deployment`, `s1d-bip360-conformance` |
| W2 | **Reproducible evidence** | Publish Phase 1 measurements with one-command reproduction. Run a public signet demo with published steps. Publish cross-implementation test vectors. | `p1-stark-feasibility-spike`, Sprint 4′ |
| W3 | **Independent security review** | A written threat model; an external review of `agile-primitives` and `agile-p2mr-wallet` (scope: key derivation, encodings, FFI); `SECURITY.md` with a private disclosure channel; a bug bounty after the first review. | new task (post Sprint 1) |
| W4 | **Open governance** | A public repository under a neutral GitHub organization. License: MIT OR Apache-2.0 for code (the Rust ecosystem norm) and BSD-3-Clause for BIP texts (bitcoin/bips norm). `CONTRIBUTING.md` with DCO sign-off, `CODE_OF_CONDUCT.md`, a no-token pledge in the README, and a funding disclosure page. | M0 (below) |
| W5 | **Communication cadence** | A design note on Delving Bitcoin, then the lifecycle BIP draft on bitcoin-dev. A short monthly progress note with no hype. Conference talks only after M3. Let Bitcoin Optech coverage happen organically through mailing-list discussion; don't solicit it. | `rl-lifecycle-bip-draft` |
| W6 | **Coalition** | Invite BIP-360/361 authors, the SHRINCS authors, Project Eleven, and 3–5 custodians to an open quantum-migration working group with public notes. Offer the lifecycle BIP to the BIP-361 authors as a framework BIP-361 could be expressed in. | after M1 |
| W7 | **Non-dilutive funding** | Grant applications (OpenSats, Brink, HRF, and others) citing W1/W2 evidence. Grants are disclosed publicly. | after M2 |

## 4. Milestones and order

| Milestone | Contents | Exit criterion |
| :--- | :--- | :--- |
| **M0 — Foundations** | Choose the legal holder and GitHub org (§6). Secure domains. Add license files, `CONTRIBUTING.md`, `SECURITY.md`, the no-token pledge, and the funding disclosure. Make the repository public. | Repo is public and licensed; owner has approved the pledges |
| **M1 — First contact** | Post the Delving design note. Begin reviewing BIP-360/361 work. | At least 3 substantive replies from recognized contributors, whether they agree or disagree |
| **M2 — Evidence** | Phase 1 results and go/no-go memo published. Sprint 1 crates released (pre-1.0) with BIP-360 conformance vectors. | A third party reproduces at least one benchmark or vector set |
| **M3 — Upstream** | BIP-360 Inquisition PR opened. Lifecycle BIP draft posted to bitcoin-dev. | PR under active review; draft discussed on the list |
| **M4 — Public demo** | Public signet demo of the three-break failover. Security review scoped and started. | Demo reproduced by someone outside the project |
| **M5 — Review complete** | External security review report published with fixes. Bug bounty opened. | Report public |

## 5. Signals to track

Track these instead of vanity metrics (stars, followers):

- substantive public replies from recognized protocol contributors;
- reviews BitAgile has given to others;
- upstream PRs merged or under review;
- independent reproductions;
- grants awarded;
- organic Optech mentions;
- critical findings received and fixed.

## 6. Legal and organizational structure

Holding the protocol work separately from commercial interests is a credibility requirement. It does not have to be a separate company on day one.

| Option | When it fits |
| :--- | :--- |
| A. Inside the current company, branded separately | Now, while there's no revenue or external funding. Requires: a neutral GitHub org, permissive licenses, individual authorship on BIPs, and public disclosure of the company relationship. |
| B. Separate company (spin-out) | When the commercial lines (roadmap §5) sign customers, raise outside capital, or hire dedicated staff, or when the parent company's business could look like a conflict of interest. |
| C. Non-profit or fiscally sponsored stewardship of the protocol repositories | Later, if multiple organizations contribute and neutrality matters more than control. |

**Decision (2026-12-09): Option A.** BitAgile stays inside the current company (Panda Intelligence, disclosed in `docs/FUNDING.md`) under its own name and a neutral GitHub organization. The project moves to Option B when any of the Option B triggers occurs.

Whichever option is chosen: register the trademark and domains to the holding entity, keep IP assignment documented so a later spin-out is clean, and get legal advice in the relevant jurisdiction before taking money from custodians.

## 7. Naming

- The project name stays **BitAgile**. No conflicting crypto project or software was found on 2026-12-09.
- Avoid names that sound like a new coin (anything with "-coin", "Next", "New", or a "Q-" prefix).
- BIP drafts use descriptive titles without branding, e.g. "Suite Lifecycle for Signature Algorithms".
- **Domains, as of 2026-12-09:** `bitagile.com` has been registered since 2020 and is listed for sale on a domain marketplace. `bitagile.org` and `bitagile.io` were reported as not registered. `.org` fits an open-source protocol project, and `.com` can come later for commercial use.

## 8. M0 checklist (decided 2026-12-09)

| Item | Owner | Status |
| :--- | :--- | :--- |
| Legal holder: Option A (inside the current company) | project owner | ✅ decided |
| Licenses: code MIT OR Apache-2.0; docs/BIPs BSD-3-Clause (`LICENSE-MIT`, `LICENSE-APACHE`, `docs/LICENSE-BSD-3-Clause`; the split is explained in `README.md` § License) | Claude | ✅ added |
| `CONTRIBUTING.md` (DCO), `SECURITY.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), `docs/FUNDING.md` | Claude | ✅ added |
| No-token pledge and project pledges in `README.md` | Claude | ✅ added |
| Register `bitagile.org` (primary) | project owner | ✅ done 2026-12-09 |
| Register `bitagile.io` (defensive, optional); get a price quote for `bitagile.com` | project owner | ⏳ optional; `.io` was still unregistered on 2026-12-09 |
| Create a neutral GitHub organization and transfer this repository into it | project owner | ✅ done 2026-12-09: `github.com/bitagile/BitAgile` |
| Enable GitHub private vulnerability reporting on the repository (Settings → Security) | project owner | ✅ enabled 2026-12-09 |
| Publish a conduct/security contact address and update `SECURITY.md` and `CODE_OF_CONDUCT.md` | project owner + Claude | ✅ `security@bitagile.org` published 2026-12-09 |
| Configure mail delivery for `bitagile.org` (MX records, SPF/DMARC) and confirm `security@bitagile.org` receives a test message | project owner | ✅ done 2026-12-09: inbound MX via Hostinger, root SPF set, outbound via Resend (DKIM, `send.` subdomain), DMARC `p=none`; test message received |
| Make the repository public | project owner | ✅ public 2026-12-09: `github.com/bitagile/BitAgile` |
