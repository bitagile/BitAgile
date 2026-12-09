# Contributing to BitAgile

Thank you for your interest. BitAgile is a proposal to *upgrade* Bitcoin. It is not a new coin. Contributions are judged on technical merit and reproducibility.

## Ground rules

- **No token, no fork, no protocol fees, no patents.** Contributions that promote any of these won't be accepted. See the project pledges in `README.md`.
- **Upstream first.** If an improvement belongs in BIP-360, BIP-361, or another upstream proposal, contribute it there and link it here.
- **Reproducible claims.** Any performance or size claim must come with a command that reproduces it, or carry an `[UNMEASURED]` / `[CITATION NEEDED]` tag.
- **English** is used for all code, documentation, issues, and reviews.

## Developer Certificate of Origin (DCO)

Every commit must be signed off. A sign-off certifies the [Developer Certificate of Origin 1.1](https://developercertificate.org/):

```text
Signed-off-by: Your Name <you@example.com>
```

Use `git commit -s`. The project doesn't require a CLA.

## Licensing of contributions

Code contributions are dual-licensed under MIT OR Apache-2.0. Contributions to specifications and BIP drafts under `docs/` are licensed under BSD-3-Clause. See the License section of `README.md`.

## Workflow

1. Open an issue describing the problem or proposal before starting large changes.
2. Branch from `main` and keep each pull request focused on one change.
3. Rust code must pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
4. Specification changes must keep identifiers, byte layouts, and cross-references consistent across `docs/specs/00`–`04`.

## Security issues

Don't open public issues for vulnerabilities. Follow `SECURITY.md`.

## Code of conduct

Participation is governed by `CODE_OF_CONDUCT.md`.
