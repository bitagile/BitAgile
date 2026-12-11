# [Draft] BitAgile: a suite-generic lifecycle for retiring broken signature algorithms

*Draft design note for Delving Bitcoin. Not posted yet; ready for owner review. Feedback wanted.*

## TL;DR

Today's quantum migration proposals each handle one step: BIP-360 adds an output type with no key path (P2MR); BIP-361 schedules a single, one-time sunset of ECDSA and Schnorr; SHRINCS and SHRIMPS supply compact hash-based signatures. BitAgile asks what the *general* version looks like. Suppose every signature suite, including the post-quantum ones we are about to deploy, eventually needs to be retired. What fixed rules would let wallets and consensus do that repeatedly, without moving coins to new addresses ahead of time, and without confiscating coins that have a credible rescue path?

The proposal has two parts:

1. **An orthogonality invariant for P2MR trees.** A standard BitAgile output commits to spending leaves that rest on at least two independent hardness assumptions (e.g. secp256k1 + lattice + hash-only).
2. **A three-state lifecycle per suite**, `S0 Active → S1 Drain-only → S2 Disabled`, with defined spend paths at S2.

We also measured a third part, a proof-verifier leaf (`0xc6`), and are not proposing it (§3).

The full specs (Draft v0.3.0), the roadmap, the measurements, and the project pledges are public at https://github.com/bitagile/BitAgile. We are not proposing a token, a fork, protocol fees, or patents. The parts are written so that each one can be adopted on its own (§5).

## 1. Multi-assumption P2MR outputs

BitAgile is a profile on top of BIP-360. It uses the same witness v2 output, `TapLeaf`/`TapBranch` hashing, and control block. It adds leaf versions only:

| Leaf version | Suite | Assumption |
| :--- | :--- | :--- |
| `0xc0` | BIP-342 tapscript (Schnorr) | secp256k1 ECDLP |
| `0xc2` | ML-DSA (FN-DSA once FIPS 206 is final) via `OP_CHECKAGILESIG` | structured lattices |
| `0xc4` | SLH-DSA (SHRINCS / SHRIMPS once their BIP is final) via `OP_CHECKAGILESIG` | hash functions only |

`0xc6` stays reserved and unassigned; wallets must not use it.

The wallet tree has three leaves: Schnorr at depth 1, and lattice and hash-only at depth 2. While secp256k1 is healthy, spends use the depth-1 Schnorr leaf, which costs about 17 vB more than a P2TR key-path spend (leaf script plus a 33-byte control block). If secp256k1 is disabled, the wallet spends the depth-2 leaf of the same output. The address stays the same. All keys come from one BIP-39 seed through a hardened-only BIP-32 path feeding the standard FIPS 204/205 seed-based keygen.

Tree construction enforces that the leaves span at least two assumptions. An all-lattice tree is rejected.

## 2. The lifecycle state machine

Each suite, and each legacy output type, is in one of three states:

- **S0 Active.** No restrictions.
- **S1 Drain-only isolation.** The suite can still sign, but every non-`OP_RETURN` output of a transaction spending an S1 input must be P2MR. Coins can leave the weak suite but cannot be sent back into it. BIP-361 Phase A is this rule applied to secp256k1.
- **S2 Bare-signature disablement.** Spends that rely on the suite's signature alone are invalid. The coins stay spendable through (a) a different leaf in the same P2MR tree, or (b) commit-delay-reveal for legacy outputs whose public key has never been exposed: commit on chain to the spend, wait a fixed delay, then reveal. The key appears only after the commitment, so a quantum attacker can't front-run. This follows BIP-361's commit/reveal discussion; parameters are open. BIP-361 Phase B is the S2 rule applied to secp256k1.

The activation soft fork defines two ways to move a suite between states:

- **Scheduled sunset.** Version-bits signalling, followed by fixed block windows.
- **Canary fast-track.** The activation fork commits in advance to a canary challenge for each suite, e.g. a key for which nobody knows the private key. If a valid solution appears on chain, it is objective evidence that the suite is practically broken, and the suite moves to S2 after a fixed buffer of about 2,016 blocks.

**The confiscation question, stated plainly.** Outputs whose public key is already on chain (P2PK, P2TR key path, reused addresses, revealed scripts) and that weren't migrated before S2 have no rescue path in v1 and are frozen. Anyone with a CRQC can forge them, and commit-delay-reveal can't protect a key the attacker already knows. We state this as an explicit exception to our non-confiscation invariant: forgeable coins are a cost to every holder, through fungibility. BIP-361 also leaves P2PK out of rescue.

Two mitigations. First, the S1 drain-only window, with a long scheduled sunset, is the primary migration path. Second, a freeze is not a burn: a later soft fork that adds a rescue verifier can restore a spending path for HD-derived outputs. Our earlier draft froze only non-HD P2PK, because it assumed an on-chain zero-knowledge seed rescue; §3 explains why we dropped that. We would especially like pushback on this point.

## 3. Considered, measured, not proposed: the proof-verifier leaf

Earlier drafts proposed a fixed STARK verifier (`OP_STARK_VERIFY` under `0xc6`) for zero-knowledge seed-preimage rescues (Seed-Lifting, prior art going back to a 2023 paper and BIP-361) and for future suites as proof-verified circuits, with a 64 KB proof cap, 4 ms per proof, and 4 MiB of verifier memory. We measured it first:

- **zkVM verifier (RISC Zero 3.1.0).** Succinct proofs are about 223 KB, 3.4× the cap, whatever the number of signatures inside. They verify in about 10–12.7 ms on an M4 Pro, against 4 ms. Batching 16 ML-DSA-44 signatures gives 14,016 B per input, +276% versus native ML-DSA-44 witnesses. The only commitment hash available is Poseidon2, which our profile forbids on chain. The proven soundness is 41.57 bits.
- **Fixed-shape AIR (Plonky3, Keccak AIR as a proxy).** Proofs of 622,706–1,241,076 B and verification in 14.1–26.8 ms, with a wide trace. A useful side result: SHA-256 commitments cost nothing over Poseidon2. A narrow signature AIR was not built.

Both go/no-go questions we fixed in advance came back NO-GO on chain, so `0xc6` is not in the activation proposal. The fixed-shape verifier stays a research track. Its one gate is a real signature (or seed-rescue) circuit, at width ≤ 64 with SHA-256 commitments, measured against all of those limits.

The same work does give an off-chain result. A proof of the seed-to-key relation proves in 5 s on an NVIDIA L4 GPU, and is 223,402 B with a 12.36 ms verify. The reported April 2026 bitcoin-dev proof of concept gives ~1.7 MB and ~1.8 s. Off chain, size and the 4 ms budget don't matter, so we are pursuing a seed-ownership attestation. Proofs are generated on the holder's own device and could later serve as evidence for a rescue fork.

## 4. What this does and does not require

It is not "forkless". It requires one activation soft fork: leaf versions `0xc2` and `0xc4`, `OP_CHECKAGILESIG`, the lifecycle rules, and a per-block verification-cost budget. Each state transition is itself a consensus rule change, scheduled by mechanisms that activation fork defines. The claim is narrower: after activation, *retiring* a suite needs no new BIP. *Adding* a suite still needs a soft fork, which reuses the same registry and lifecycle.

## 5. Adopting the parts separately

Each part should be useful even if the others are rejected:

- **Wallet SDK.** Rust crates that also have a plain-BIP-360 profile and are tested against BIP-360's own vectors. Useful even if no BitAgile leaf version is ever adopted.
- **Lifecycle rules.** These will be written up as a standalone BIP draft that applies to any suite, secp256k1 included. We see it as a framework BIP-361 could be expressed in, not a competitor to it.
- **Migration tooling.** An offline exposure scanner that reports which coins have public keys already on chain. Useful whichever output type wins.
- **Inquisition.** We intend to port BIP-360 itself to Bitcoin Inquisition first, independently of BitAgile, then prototype the BitAgile rules on top.

## Open questions

1. Should the lifecycle be generic across suites, or should each sunset get its own BIP, as BIP-361 does for secp256k1?
2. Is an objective, on-chain canary trigger acceptable as a path to S2, or must every S2 transition go through signalling?
3. Without an on-chain ZK rescue, every exposed-key output not migrated before S2 is frozen. Is that line acceptable, given the S1 window and the option of a later rescue fork?
4. What should commit-delay-reveal's delay and commitment format be, and how should it interact with mempool policy?
5. Is any STARK verifier acceptable in consensus at all, and what measurements would change your answer?
6. Does the orthogonality invariant belong in consensus, or only in wallet policy?

Specs and measurements: https://github.com/bitagile/BitAgile

## References

- BitAgile specs (Draft v0.3.0): https://github.com/bitagile/BitAgile/blob/main/docs/specs/00-architecture-overview.md
- BitAgile roadmap: https://github.com/bitagile/BitAgile/blob/main/docs/roadmap.md
- ADR 0001, STARK verifier architecture: https://github.com/bitagile/BitAgile/blob/main/docs/adr/0001-stark-verifier-architecture.md
- Phase 1 go/no-go memo and results: https://github.com/bitagile/BitAgile/blob/main/research/stark-spike/README.md

- BIP-360 (Draft): https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
- BIP-361 (Draft): https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki
- SHRINCS: https://blog.blockstream.com/shrincs-324-byte-stateful-post-quantum-signatures-with-static-backups/
- SHRIMPS: https://blog.blockstream.com/shrimps-2-5-kb-post-quantum-signatures-across-multiple-stateful-devices/
- zk-STARK BIP-86 recovery PoC (bitcoin-dev, April 2026): https://groups.google.com/g/bitcoindev/c/Q06piCEJhkI
