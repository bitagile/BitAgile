# Implement: Track L

1. **Read** everything listed under "Read first" in the PRD. Make a short internal list of every normative rule in Spec 02 §2–§3.
2. **Skeleton**: create `docs/bips/bip-suite-lifecycle.mediawiki` with the preamble and every section from R1. Also create `docs/bips/README.md`.
3. **Specification**: write R2 and R3 first. Present the state × input/output rules as a mediawiki table, then add precise prose for each rule.
4. **Deployment**: write R4. Mark the example parameters as examples.
5. **Rationale**: cover R4's risks, R5, R6, and R7.
6. **Self-check**:
   - go through every acceptance criterion;
   - search for `0xc6` and `OP_STARK_VERIFY` and confirm neither appears in any normative rule;
   - count words.
7. **Differences**: write the R8 list.
8. **Handoff**: write `handoff.md` and include the proposed Spec 02 changes in it. Then stop.

## Validation commands (include them in the handoff with exit codes)

```bash
test -f docs/bips/bip-suite-lifecycle.mediawiki && echo ok
grep -nE "0xc6|OP_STARK_VERIFY" docs/bips/bip-suite-lifecycle.mediawiki   # matches only in Rationale/Related Work, never in Specification
sed -e 's/<[^>]*>//g' docs/bips/bip-suite-lifecycle.mediawiki | wc -w
git status --short   # only allowed paths
```

## Rules

- No commits and no pushes.
- Edit only the allowed paths.
- Don't invent facts about other proposals. If a source is missing, write `[CITATION NEEDED]`.
