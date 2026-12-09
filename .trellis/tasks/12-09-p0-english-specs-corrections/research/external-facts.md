# External facts for Phase 0 (gathered 2026-12-09)

Gathered by the main session from primary sources where possible. Items marked *(secondary)* come from search snippets or press coverage and must be cited as "reported" rather than as fact.

## BIP-360 (P2MR): primary source, bitcoin/bips `bip-0360.mediawiki`
- Status: **Draft**, consensus soft fork. Assigned 2024-12-18; latest version 0.12.1 (2026-07-24). Authors: Hunter Beast, Ethan Heilman, Isabel Foxen Duke. Previously named P2QRH, then P2TSH.
- Witness **v2**; scriptPubKey `OP_2 OP_PUSHBYTES_32 <32-byte Merkle root>`; Bech32m, mainnet `bc1z...`.
- Leaf hash: `TaggedHash("TapLeaf", leaf_version || compact_size(len(script)) || script)`, where `leaf_version = c[0] & 0xfe`. **The tag is plain "TapLeaf", not a BitAgile-specific tag.**
- Branch hash: `TaggedHash("TapBranch", lesser || greater)` (lexicographic order). The computed root must equal the witness program.
- Control block: `1 + 32*m` bytes, `0 <= m <= 128`, with no internal key. **The lowest (parity) bit of `c[0]` is unused and MUST be 1.** (BitAgile Spec 01 currently says 0, which is incompatible.)
- m = 0 (single-leaf tree) is described as anyone-can-spend with script execution skipped. Check this behavior before relying on depth-0 trees.
- Leaf versions: only `0xc0` (BIP-342 tapscript) is defined. Unknown leaf versions "must succeed" (an upgrade hook). BIP-360 itself adds **no** PQ signature opcodes; it names OP_SUCCESSx / new leaf versions as the future PQ path. It suggests multiple PQ signatures for redundancy, and says ML-DSA/SLH-DSA need scrutiny before use.
- BIP-360 protects against long-exposure attacks without PQ signatures. Short-exposure (mempool) protection still requires PQ signatures.

## BIP-361 (Post-Quantum Migration and Legacy Signature Sunset): primary source, bitcoin/bips `bip-0361.mediawiki`
- Status: **Draft**, consensus soft fork. Assigned 2026-02-11. Authors: Jameson Lopp, Christian Papathanasiou, Ian Smith, Joe Ross, Steve Vaile, Pierre-Luc Dallaire-Demers. Depends on a PQ signature BIP that is still TBD.
- **Phase A**: disallow sending to quantum-vulnerable scripts; about 160,000 blocks (~3 years) after activation.
- **Phase B**: at a flag-day height, legacy ECDSA/Schnorr spends must satisfy a quantum-safe rescue protocol. The BIP's own text is inconsistent on timing (the abstract says ~5 years after activation; the table says 2 years after Phase A).
- Rescue rationale: knowledge asymmetry, i.e. proving knowledge of a hardened-derivation parent xpriv. ZK-STARK rescue and commit/reveal are both discussed. **P2PK has no known asymmetry; the authors point to a separate "Hourglass" BIP for P2PK.**
- Implication for BitAgile: BIP-361 already contains "freeze + ZK rescue". BitAgile's contribution is the *generalization* (any suite, S0/S1/S2, the canary fast-track, P2MR orthogonal leaves), not the idea of a rescue path.
- BIP-361 Phase A ≈ BitAgile S1 Drain-Only; BIP-361 Phase B ≈ BitAgile S2 with rescue.

## Seed-Lifting prior art
- bitcoin-dev, April 2026: "Post-Quantum BIP-86 Recovery via zk-STARK Proof of BIP-32 Seed Knowledge" (attributed to Olaoluwa Osuntokun) — https://groups.google.com/g/bitcoindev/c/Q06piCEJhkI
  - risc0 zkVM (STARK). Reported on Apple M4 Max: **~55 s prove, ~1.7 MB proof, ~1.8 s verify**, unoptimized PoC. *(secondary figures)*
  - **These numbers are ~26x over BitAgile's `MAX_STARK_PROOF_BYTES = 65,536` and ~360x over the ≤5 ms verify target.** Spec 02/03 must flag this directly.
  - Builds on a 2023 "seed lifting" paper.
- Project Eleven (with Jim Posen) reportedly released a Q-Day recovery prototype in July 2026, which excludes Satoshi-era/pre-2012 wallets. *(secondary)*
- EIP-8425 (Ethereum) describes a similar seed-to-account recovery proof, with a reported proof size of ~222 KB. *(secondary)* — https://eips.ethereum.org/assets/eip-8425/

## SHRINCS / SHRIMPS (Blockstream; Jonas Nick et al.)
- SHRINCS: stateful hash-based signatures with a stateless fallback. A draft BIP / `OP_CHECKSHRINCS` exists. Reported sizes vary by draft and parameters: original blog ~324 B stateful (growing ~16 B per signature); later draft BIP 548 B stateful with a **48 B pubkey** and a **5,777 B stateless fallback**. Another source says ~4,336 B fallback. *(secondary — cite the specific Blockstream post and mark as parameter-dependent)*
  - https://blog.blockstream.com/shrincs-324-byte-stateful-post-quantum-signatures-with-static-backups/
  - https://blog.blockstream.com/op_checkshrincs-a-hash-based-signature-opcode-for-post-quantum-bitcoin/
- SHRIMPS: multi-device. With n_dev = 2^10 and n_dsig = 1, the signature is **2,564 B** (vs SLH-DSA-128s 7,856 B). — https://blog.blockstream.com/shrimps-2-5-kb-post-quantum-signatures-across-multiple-stateful-devices/
- So the Spec 01 table values (48 B + 548 B; 48 B + 2,564 B; 5,777 B stateless) match published Blockstream figures. Cite them and mark them as parameter-dependent; they aren't unsourced.

## NIST PQC standards
- FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA): final (Aug 2024). ML-DSA has standardized deterministic keygen from a 32-byte seed ξ (`ML-DSA.KeyGen_internal(ξ)`). SLH-DSA keygen takes explicit seeds (SK.seed, SK.prf, PK.seed).
- **FIPS 206 (FN-DSA / Falcon): NOT final** as of the latest sources (mid-2026). It is draft only, and parameters and encodings may change. Final publication is expected late 2026 to early 2027. *(secondary)* Spec text must say "FIPS 206 (draft)". FN-DSA keygen uses floating-point Gaussian sampling, and deterministic keygen is implementation-defined. Pin a specific implementation, or defer FN-DSA keygen determinism.

## Other references to include in prior art (status unverified; describe neutrally)
- Bitcoin Inquisition (signet soft-fork testbed): the venue for prototyping consensus changes.
- OP_CAT / STARK-verification-in-script discussions (e.g. StarkWare/Bitcoin Wildlife Sanctuary work), relevant to `OP_STARK_VERIFY`.
- Project Eleven (quantum readiness research and tooling).
