# Security Policy

## Status

BitAgile is **pre-release research software**. Nothing in this repository has been audited, and none of it may be used with real funds. P2MR outputs must not be created on Bitcoin mainnet before BIP-360 activates (see `docs/specs/01-bip-agile-p2mr-and-hd-wallet.md` §1).

## Reporting a vulnerability

Report vulnerabilities **privately**, by either channel:

- **Email:** `security@bitagile.org`
- **GitHub:** private vulnerability reporting, through the "Report a vulnerability" button on the repository's **Security** tab

Don't open public issues, pull requests, or discussions about a suspected vulnerability.

Please include:
- the affected component (crate, spec section, or tool) and commit hash;
- a description of the impact;
- steps or a proof of concept that reproduces it.

## What to expect

- Acknowledgement within 7 days.
- Assessment and a planned fix timeline within 30 days.
- Coordinated disclosure: findings are published, with credit unless you'd rather not be credited, once a fix is available or 90 days have passed, whichever comes first.

## Scope

In scope: `crates/*`, `tools/*`, the specifications in `docs/specs/`, and BIP drafts in `docs/bips/`. That includes design flaws in the specifications, such as consensus-split risks, confiscation paths not covered by the documented Invariant I4 exception, and DoS vectors in the VCU budget.

A bug bounty will be announced after the first external security review (see `docs/credibility-plan.md`, milestone M5).
