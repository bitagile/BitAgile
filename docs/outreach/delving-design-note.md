# [Draft] BitAgile: a suite-generic lifecycle for retiring broken signature algorithms

*Draft design note for Delving Bitcoin. Not posted yet; ready for owner review. Feedback wanted.*

## TL;DR

Today's quantum migration proposals each handle one step: BIP-360 adds an output type with no key path (P2MR); BIP-361 schedules a single, one-time sunset of ECDSA and Schnorr; SHRINCS and SHRIMPS supply compact hash-based signatures. BitAgile asks what the *general* version looks like. Suppose every signature suite, including the post-quantum ones we are about to deploy, eventually needs to be retired. What fixed rules would let wallets and consensus do that repeatedly, without moving coins to new addresses ahead of time, and without confiscating coins that have a credible rescue path?

The proposal has three parts:

1. **An orthogonality invariant for P2MR trees.** A standard BitAgile output commits to spending leaves that rest on at least two independent hardness assumptions (e.g. secp256k1 + lattice + hash-only).
2. **A three-state lifecycle per suite**, `S0 Active → S1 Drain-only → S2 Disabled`, with a rescue path at S2.
3. **An optional proof-verifier leaf (`0xc6`)** so that suites added later can arrive as proof-verified circuits instead of new opcodes. We consider this the most speculative part, and we are measuring it before we argue for it.

The full specs (Draft v0.2.0), the roadmap, and the project pledges are public at https://github.com/bitagile/BitAgile. We are not proposing a token, a fork, protocol fees, or patents. The parts are written so that each one can be adopted on its own (see §5).

## 1. Multi-assumption P2MR outputs

BitAgile is a profile on top of BIP-360. It uses the same witness v2 output, `TapLeaf`/`TapBranch` hashing, and control block. It adds leaf versions only:

| Leaf version | Suite | Assumption |
| :--- | :--- | :--- |
| `0xc0` | BIP-342 tapscript (Schnorr) | secp256k1 ECDLP |
| `0xc2` | ML-DSA (FN-DSA once FIPS 206 is final) via `OP_CHECKAGILESIG` | structured lattices |
| `0xc4` | SLH-DSA (SHRINCS / SHRIMPS once their BIP is final) via `OP_CHECKAGILESIG` | hash functions only |
| `0xc6` | proof-verified plugin via `OP_STARK_VERIFY` (optional) | FRI hash assumptions plus whatever the verified scheme assumes |

The default wallet tree has three leaves: Schnorr at depth 1, and lattice and hash-only at depth 2. While secp256k1 is healthy, spends use the depth-1 Schnorr leaf, which costs about 17 vB more than a P2TR key-path spend (leaf script plus a 33-byte control block). If secp256k1 is disabled, the wallet spends the depth-2 leaf of the same output. The address stays the same, and nothing had to be moved in advance. All keys come from one BIP-39 seed through a standard BIP-32 path that uses hardened derivation only. That path only supplies seeds to the standard FIPS 204/205 seed-based keygen functions.

Tree construction enforces that the leaves span at least two assumptions. A tree made only of lattice leaves is rejected.

## 2. The lifecycle state machine

Each suite, and each legacy output type, is in one of three states:

- **S0 Active.** No restrictions.
- **S1 Drain-only isolation.** The suite can still sign, but every non-`OP_RETURN` output of a transaction spending an S1 input must be P2MR. Coins can leave the weak suite but cannot be sent back into it. BIP-361 Phase A is this rule applied to secp256k1.
- **S2 Bare-signature disablement.** Spends that rely on the suite's signature alone are invalid. The coins stay spendable through (a) a different leaf in the same P2MR tree, or (b) a seed-preimage rescue proof for HD-derived legacy outputs. BIP-361 Phase B is this rule applied to secp256k1.

The activation soft fork defines two ways to move a suite between states:

- **Scheduled sunset.** Version-bits signalling, followed by fixed block windows.
- **Canary fast-track.** The activation fork commits in advance to a canary challenge for each suite, e.g. a key for which nobody knows the private key. If a valid solution appears on chain, it is objective evidence that the suite is practically broken, and the suite moves to S2 after a fixed buffer of about 2,016 blocks.

**The confiscation question, stated plainly.** Non-HD, randomly generated outputs whose public key is already exposed (mostly early P2PK) have no preimage to prove knowledge of. Unless they migrate through commit-delay-reveal before S2, they are frozen. We make this an explicit exception to our "non-confiscation" invariant rather than hide it. Our reasoning: coins anyone with a CRQC can forge are a cost to every holder, through fungibility. BIP-361 also leaves P2PK out of rescue. We would especially like pushback on this point.

## 3. Rescue and the proof-verifier leaf

The seed-preimage rescue (Seed-Lifting) is prior art, not our invention. It goes back to the 2023 seed-lifting paper. In April 2026, a zk-STARK proof of BIP-32 seed knowledge for BIP-86 outputs was demonstrated on the bitcoin-dev list, with a reported ~1.7 MB proof, ~55 s to prove, and ~1.8 s to verify. BIP-361 discusses the same approach.

What BitAgile adds is putting rescue proofs and future signature suites behind **one** fixed verifier (`0xc6`), with a fixed per-proof cost in a separate verification-cost budget. The budget is 80,000 units per block at 5 µs per unit, which bounds worst-case validation at 400 ms.

We know the numbers above don't fit this design yet. The reported rescue proof is about 26× our 64 KB proof cap and about 450× our 4 ms per-proof verification cost. That is why the next phase of work is a measurement spike, not code:

- single PQ signature verification inside a proof, and a batch of 16;
- the full rescue relation;
- a decision between a zkVM verifier (program hash as the key) and a fixed-shape AIR verifier.

If neither the rescue proof nor batch aggregation gets within our limits, we will drop `0xc6` to "future work". Parts 1 and 2 still stand without it.

## 4. What this does and does not require

It is not "forkless". It requires one activation soft fork: the BitAgile leaf versions, `OP_CHECKAGILESIG`, `OP_STARK_VERIFY` (if kept), and the lifecycle rules. Each state transition is itself a consensus rule change, scheduled by mechanisms that activation fork defines. The claim is narrower: after activation, retiring a suite does not need a new BIP, and (if `0xc6` survives) neither does adding one.

## 5. Adopting the parts separately

Each part is meant to be useful even if the others are rejected:

- **Wallet SDK.** Rust crates that also have a plain-BIP-360 profile and are tested against BIP-360's own vectors. Useful even if no BitAgile leaf version is ever adopted.
- **Lifecycle rules.** These will be written up as a standalone BIP draft that applies to any suite, secp256k1 included. We see it as a framework BIP-361 could be expressed in, not a competitor to it.
- **Migration tooling.** An offline exposure scanner that reports which coins have public keys already on chain. Useful whichever output type is chosen in the end.
- **Inquisition.** We intend to port BIP-360 itself to Bitcoin Inquisition first, as a contribution independent of BitAgile, and only then prototype the BitAgile rules on top.

## Open questions

1. Should the lifecycle be generic across suites, or should each sunset get its own BIP, as BIP-361 does for secp256k1?
2. Is an objective, on-chain canary trigger acceptable as a path to S2, or must every S2 transition go through signalling?
3. Is the explicit P2PK exception the right line? If not, what is the alternative for outputs with no rescue path?
4. For `0xc6`: is any STARK verifier acceptable in consensus, and is a zkVM program-hash design more or less reviewable than a fixed-shape AIR?
5. Does the orthogonality invariant belong in consensus, or only in wallet policy?

Specs, roadmap, and measurements as they land: https://github.com/bitagile/BitAgile

## References

- BitAgile specs (Draft v0.2.0): https://github.com/bitagile/BitAgile/blob/main/docs/specs/00-architecture-overview.md
- BitAgile roadmap: https://github.com/bitagile/BitAgile/blob/main/docs/roadmap.md

- BIP-360 (Draft): https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
- BIP-361 (Draft): https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki
- SHRINCS: https://blog.blockstream.com/shrincs-324-byte-stateful-post-quantum-signatures-with-static-backups/
- SHRIMPS: https://blog.blockstream.com/shrimps-2-5-kb-post-quantum-signatures-across-multiple-stateful-devices/
- zk-STARK BIP-86 recovery PoC (bitcoin-dev, April 2026): https://groups.google.com/g/bitcoindev/c/Q06piCEJhkI
