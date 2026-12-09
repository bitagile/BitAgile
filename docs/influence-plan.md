# BitAgile Influence Plan

- **Status**: Approved by the project owner, 2026-12-09
- **Builds on**: [`credibility-plan.md`](./credibility-plan.md) (principles, workstreams W5/W6, milestones M0–M5), [`roadmap.md`](./roadmap.md)

## 1. Principle: influence follows credibility

Bitcoin's protocol community distrusts projects that are louder than their output. So BitAgile widens its reach only behind evidence, and each circle below opens only after the milestone it depends on is reached. Every public artifact must be reproducible and neutral, and must keep the pledges (no token, no fork, no protocol fees, no patents).

## 2. Four circles

| Circle | Who | Why they matter | Main instruments | Opens at |
| :--- | :--- | :--- | :--- | :--- |
| **1. Protocol developers** | Bitcoin Core / Inquisition contributors, BIP-360/361 authors, reviewers | They decide whether proposals advance | Substantive reviews of others' work; the BIP-360 Inquisition port; the lifecycle BIP draft; Delving and bitcoin-dev threads; technical talks and workshops at developer-focused events (e.g. bitcoin++, TABConf, Advancing Bitcoin) | M1 |
| **2. Institutions** | Custodians, ETF issuers, treasuries, auditors, insurers | Budgets, public voice, economic-node weight in activation | Open Quantum Readiness Assessment framework; quarterly exposure report; working-group seats | M2 |
| **3. Academia** | PQC and security researchers | Long-term endorsement of the security arguments | A paper formalizing the lifecycle state machine and the orthogonality invariant (IACR ePrint first, then a security/cryptography venue); outside review of our assumptions | M2 |
| **4. Public, media, and miners** | Bitcoin users, journalists, mining pools | Public understanding; miner signalling is the last step of activation | **Bitcoin Quantum Exposure Dashboard** (§3); bilingual (English/Chinese) briefings for mining pools; plain-language explainers | Dashboard v1 launch |

Organic coverage (e.g. Bitcoin Optech) follows substantive mailing-list discussion. We never solicit it.

## 3. Flagship asset: Bitcoin Quantum Exposure Dashboard

A public, regularly updated measurement of how much bitcoin sits in outputs whose public keys are already on chain (long-exposure risk), broken down by output type and by age.

Why it's the flagship:
- **Neutral.** It uses only aggregate public chain data, never user data, and it is useful whichever migration proposal wins.
- **Citable.** Proposals, researchers, and the press already quote exposure figures. BIP-361, for example, states a share of bitcoin with revealed public keys. A reproducible, open-methodology source becomes the default citation.
- **Reproducible.** It ships with an open methodology, code, and block height and hash. Anyone running a full node can regenerate the numbers.
- **Connected to the business.** It brings institutional enquiries to the quantum-risk assessment line (`roadmap.md` §5) without making the dashboard itself commercial.

Rules:
- Every published figure states its block height, block hash, code version, and methodology version.
- Limitations are listed next to the numbers, not hidden. Examples: coins with exposed keys may be lost or unspendable; exposure through xpubs can't be seen on chain.
- No address-level "naming and shaming" of individual holders beyond what the aggregate categories require. Satoshi-era P2PK coins are reported as a category.
- Release cadence: v1 launch, then quarterly updates with a short written report.

Implementation: Trellis tasks `12-09-rd1-exposure-dataset-pipeline` and `12-09-rd2-exposure-dashboard-site` (under `12-09-adoption-mvp-roadmap`).

## 4. Bilingual mining outreach

Soft-fork activation needs miner signalling, and a large share of hash rate is run by Chinese-speaking operators. BitAgile can explain quantum risk and migration to mining pools directly in Chinese. That's a capability most English-only teams lack.

- **Materials:** a Chinese translation of the design note and the dashboard summary. These are maintained translations of the English originals, and the English text remains authoritative.
- **Message:** it's informational, not lobbying. Explain the risk, the proposals (BIP-360/361 and BitAgile), and what signalling would mean. Never ask pools to signal for a specific proposal before it has community review.
- **Opens:** after M3 (proposals under public review).

## 5. Sequence

| When | Actions |
| :--- | :--- |
| **Now → M1** | Post the Delving design note. Start reviewing others' BIP-360/361 work. Build the dashboard pipeline (rd1). |
| **M1 → M2** | Launch dashboard v1 with methodology. Publish the Quantum Readiness Assessment framework. Start the paper draft. |
| **M2 → M3** | Quarterly report #1. Submit the paper to ePrint. Propose working-group meetings. First developer-event talk. |
| **M3 → M4** | Mining-pool briefings (bilingual). Public signet demo walkthroughs. |

## 6. Metrics

On top of the credibility-plan signals (§5 there), track:
- external citations of the dashboard or reports (papers, BIPs, media);
- inbound institutional enquiries;
- working-group participants from outside BitAgile;
- talks accepted at developer-focused events;
- mining pools briefed.

## 7. Don'ts

- No paid promotion, influencer campaigns, or engagement bait.
- No "Bitcoin is about to be hacked" framing. State risks with dates, sources, and uncertainty.
- No claims ahead of evidence: anything unmeasured keeps its tag in public material too.
- Don't present BitAgile as competing with BIP-360/361. Present it as complementary and offer generalizations.
