# Implement: s1d

1. **Prerequisite check.** Make sure s1b has `review.md` = PASS and that `cargo test --workspace` passes. If either fails, stop.
2. **Vectors.**
   - Make a shallow clone of bitcoin/bips into a temporary directory outside the repo.
   - Find the BIP-360 vectors and copy them to `tests/vectors/bip360/`.
   - Write `SOURCE.md` with the commit hash, the URL, and any manual extraction you did.
3. **Conformance test.** Write `tests/bip360_vectors.rs` as a data-driven test over every vector. Run it. Fix any mismatches in `p2mr_tree.rs` without changing behavior beyond BIP-360 conformance. If a fix would contradict Spec 01 v0.2.0, **stop and record it in the handoff**, because that is a spec finding for Claude.
4. **Profiles.** Add `profile.rs` (R3) and thread `P2mrProfile` through `P2mrTreeBuilder` without breaking s1b's API. Use a new constructor and keep the old one defaulting to `BitAgile`.
5. **Tests.** Add the R3 and R4 profile tests.
6. **Gates.** Run fmt, clippy, and test for the whole workspace.
7. **Handoff.** Write `handoff.md`, then stop.

## Validation commands (put them in the handoff with exit codes)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p agile-p2mr-wallet --test bip360_vectors -- --nocapture
git status --short
```

## Rules

- No commits and no pushes.
- Change only the allowed paths.
- Any conflict between the specs and BIP-360 must be reported in the handoff, not fixed silently.
