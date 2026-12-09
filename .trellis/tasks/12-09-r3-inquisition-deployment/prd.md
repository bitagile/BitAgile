# Sprint 3′: BIP-360 and BitAgile deployments on Inquisition signet (placeholder)

## Status

**Not ready for implementation.** Claude will finish planning this task (`design.md` and `implement.md`) once these are done:
- `12-09-r3-inquisition-research` has `review.md` = PASS. Its `port-plan.md` is the input.
- Sprint 1 s1a–s1d have `review.md` = PASS. The FFI depends on those crates.

## Goal (from `docs/roadmap.md` Sprint 3′)

- (a) Port BIP-360 to Bitcoin Inquisition and open an upstream deployment PR. **Opening the PR is the project owner's decision and action.**
- (b) Deploy the BitAgile leaf versions `0xc2`/`0xc4` (`OP_CHECKAGILESIG`), the `S0/S1/S2` lifecycle rules, and the VCU budget on top. They go on a signet node that we control, and upstream as a proposal if the maintainers are interested.

## Preliminary acceptance criteria (to be finalized during planning)

- [ ] (a) The BIP-360 functional tests pass on the Inquisition branch, and the BIP-360 test vectors pass. A PR branch is ready for the owner to review.
- [ ] (b) On signet, a transaction from an `S1` input that pays to a non-P2MR output is rejected (`InvalidS1DrainOutput`), and a drain to P2MR is mined.
- [ ] (b) The consensus rules call the C1 crates through `bitagile-ffi`. There is no second implementation.
- [ ] (b) The FFI boundary is clean under ASan and UBSan (Spec 04 §3.2).
