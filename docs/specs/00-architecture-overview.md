# Spec 00: BitAgile Architecture Overview and Prior Art

- **Status**: Draft v0.3.1
- **Updated**: 2026-12-13 (v0.3.1: default P2MR post-quantum leaf versions renumbered from `(0xc2, 0xc4)` to `(0xc8, 0xca)` per [ADR 0002](../adr/0002-p2mr-leaf-version-renumbering.md) to avoid BIP-441 `0xc2` collision; v0.3.0: `0xc6` / `OP_STARK_VERIFY` removed per [ADR 0001](../adr/0001-stark-verifier-architecture.md))
- **Scope**: The BitAgile protocol stack and the MVP reference implementation

## 1. Background and Problem Statement

Ownership of bitcoin is currently authenticated entirely by the elliptic-curve discrete logarithm problem on `secp256k1` (ECDSA and Schnorr). Two threats bear on this: a cryptographically relevant quantum computer (CRQC) running Shor's algorithm, and faster classical or quantum cryptanalysis, possibly AI-assisted. Existing post-quantum upgrade proposals for public blockchains tend to share three structural weaknesses.

1. **The "replace once" assumption is fragile.** Most proposals plan a single hard-coded migration from `secp256k1` to one post-quantum algorithm. Structured lattices, multivariate schemes, and isogeny-based schemes may also turn out to have exploitable algebraic structure over the long term. Adding a new opcode by soft fork for each algorithm takes years of social coordination (an estimate, not a measurement), which may be slower than a sudden cryptanalytic break.
2. **The weakest-link problem is left open.** On a network whose coins are fungible, adding a stronger signature algorithm does not raise the network's security floor. As long as the old algorithm can still sign spends without restriction, the network is only as secure as the old algorithm **and** the new one together. Disabling the old algorithm outright, on the other hand, would permanently freeze the coins of holders who did not migrate in time.
3. **Witness size and migration friction.** NIST post-quantum signatures are roughly 10 to 120 times the size of a 64 B Schnorr signature: FN-DSA-512 is about 666 B (FIPS 206 draft), ML-DSA-44 is 2,420 B (FIPS 204), and SLH-DSA-SHA2-128s is 7,856 B (FIPS 205). If every user must move their UTXOs before a threat arrives and pay these fees immediately, migration rates are likely to be low.

**BitAgile's goal.** BitAgile adds a **cryptographic agility layer** between the signature primitives and the consensus rules. It does not change the transaction serialization, the UTXO model, the block header, or the P2P protocol. Its aims are: no extra cost for day-to-day spends while the backup leaves stay dormant; transparent failover when a suite is put under the circuit breaker; and one activation soft fork that defines a suite registry and lifecycle framework, so that retiring a suite later needs no new BIP and adding one reuses the same framework.

## 2. Design Invariants

Every module and implementation must satisfy these five invariants.

- **I1 · Wire-Protocol Preservation.** BitAgile reuses the SegWit witness-version mechanism (Witness v2, as defined by BIP-360 `P2MR`) and the Tapscript-style control block. It does not change the transaction serialization, the block header, proof of work (SHA-256d), or the supply cap.
- **I2 · Orthogonal Assumption Diversity.** Every default BitAgile wallet output must commit, in its Merkle spend tree, to spend leaves that rely on **at least two orthogonal (independent hardness assumptions)** problems. Examples: "structured lattice + hash-only signature", or "elliptic curve + structured lattice + hash-only signature". This prevents a single algebraic break from locking funds. The v1 orthogonal leaves are `0xc0` (ECDLP), `0xc8` (lattice), and `0xca` (hash-only).
- **I3 · Reusable Lifecycle Framework.** One activation soft fork defines the suite registry (Spec 01 §2) and the lifecycle framework (Spec 02 §2). *Retiring* a suite then needs no new BIP: it uses the scheduled-sunset or canary transition that the activation fork pre-commits to. *Adding* a suite (a new `alg_tag` or leaf version) needs its own soft fork, which reuses the same registry and lifecycle rather than defining new ones. BitAgile does not claim that new algorithms can be added without further forks. §2.1 lists what requires consensus changes.
- **I4 · Non-Confiscatory Deprecation, with one stated exception.** Retiring a compromised suite must go through the state machine "Active (`S0`) → drain-only isolation (`S1`) → bare-signature disablement (`S2`)". At `S2`, an output keeps a spend path if it has an unaffected orthogonal leaf in its `P2MR` tree, or if it is a legacy output whose public key has never been exposed and can therefore be spent through Commit-Delay-Reveal (Spec 02 §3). The protocol never confiscates or permanently locks an output that has such a rescue path.
  - **Exception (frozen at `S2`).** Outputs whose public key is already exposed on chain (`P2PK`, `P2TR` key path, reused hash-type addresses, revealed scripts) and that were not migrated before `S2` have **no rescue path in v1**. They are frozen at `S2`.
  - **Rationale.** These outputs are quantum-forgeable: a CRQC recovers the key from the exposed public key, so a signature proves nothing the attacker cannot also prove, and Commit-Delay-Reveal cannot protect a key the attacker already knows. Left spendable, they would be taken by whoever has a CRQC, and through fungibility a forged spend harms every holder. BIP-361 likewise leaves `P2PK` outside its rescue protocol and defers it to a separate "Hourglass" BIP.
  - **Mitigations.** (a) `S1`'s drain-only window, with a long scheduled-sunset period (Spec 02 §2.2), is the primary migration path. (b) A freeze is not a burn: a later soft fork that adds a rescue verifier (for example the seed-preimage rescue described as future work in Spec 02 §3 and Spec 03) can restore a spending path for HD-derived outputs. Off-chain seed-ownership attestations made today are non-normative, but they could serve as evidence for such a fork.
  - **Change in v0.3.0.** Earlier drafts limited this exception to non-HD `P2PK` outputs, because an on-chain zero-knowledge seed-preimage rescue was then in scope. ADR 0001 removed that rescue from v1, which widens the exception as stated above.
- **I5 · Transparent Failover for End Users.** All suite key clusters derive deterministically from one BIP-39 mnemonic. The wallet routing layer switches suites and handles degradation automatically. A receive address (`bc1z...`) stays the same across suite switches, as long as its tree still contains a leaf that is allowed under the current lifecycle state.

### 2.1 What Requires Consensus Changes

BitAgile is not "forkless". The table below lists each kind of change and what it needs at the consensus level.

| Change | Consensus requirement |
| :--- | :--- |
| BIP-360 `P2MR` (Witness v2 output type) | A soft fork of its own (BIP-360, Draft). BitAgile depends on it and does not define it. |
| **BitAgile activation** | **One soft fork.** It assigns meaning to leaf versions `0xc8` and `0xca` (avoiding BIP-440/441's Tapleaf `0xc2` per [ADR 0002](../adr/0002-p2mr-leaf-version-renumbering.md)). It defines `OP_CHECKAGILESIG` (with its initial `alg_tag` set). It introduces the verification-cost (`VCU`) budget and the per-suite lifecycle state machine (Spec 02 §2). It also pre-commits the transition mechanisms: the version-bits deployment format and the canary challenge parameters (Spec 02 §2.2). It does **not** assign leaf version `0xc6` or define `OP_STARK_VERIFY` ([ADR 0001](../adr/0001-stark-verifier-architecture.md)). |
| A suite moving `S0 → S1` (drain-only isolation) | A consensus-rule tightening: outputs are restricted and the `sigops` surcharge applies. It is scheduled by a version-bits deployment in the format pre-committed by the activation fork. Each deployment needs miner signaling, and nodes need software that knows its parameters. |
| A suite moving `S1 → S2` (bare-signature disablement) | A consensus-rule tightening: bare-signature spends are rejected. It happens at a height fixed when the `S1` deployment locks in (scheduled sunset). Alternatively, the canary challenge fast-track triggers it automatically after its buffer period. The canary path needs no new node software, because the activation fork already committed to its parameters. |
| A new natively verified `alg_tag` under `0xc8` or `0xca` | A new soft fork, which reuses the suite registry and lifecycle rules. |
| Giving meaning to a reserved or unassigned leaf version (`0xc6`, `0xcc`–`0xfe`) | A new soft fork (`0xc2` is left free for BIP-440/441; `0xc6` is reserved for research per Spec 03 and is not part of v1). |

## 3. Layered Architecture

```text
+-------------------------------------------------------------------------+
| Application and wallet layer (BIP-AgileHD wallet and policy router)      |
|  - Orthogonal derivation from one BIP-39 seed                            |
|    (secp256k1 / FN-DSA / ML-DSA / SHRIMPS / SLH-DSA)                     |
|  - Follows the Suite Health Manifest (S0/S1/S2); picks the cheapest      |
|    leaf that is currently allowed                                        |
|  - Anti-rollback counter management for stateful hash signatures         |
+------------------------------------+------------------------------------+
                                     | builds a standard Witness v2 witness stack
                                     v
+-------------------------------------------------------------------------+
| Witness container and lifecycle routing layer                            |
| (BIP-360 P2MR + BitAgile lifecycle circuit breaker)                      |
|  - Output: OP_2 <32-byte Merkle root> (no bare public key on chain)      |
|  - Control block dispatches on leaf_version to the verification suite    |
|  - Lifecycle guard: checks the leaf_version's S0/S1/S2 rules at the      |
|    current height                                                        |
+-----------------+------------------------------+------------------------+
                  | 0xc0 / 0xc8                  | 0xca
                  v                              v
+--------------------------------+ +--------------------------------+
| Native signature engines       | | Hash-only fallback engine      |
| - 0xc0: Schnorr (BIP-342)      | | - SHRIMPS (multi-device,       |
| - 0xc8: FN-DSA / ML-DSA        | |   stateful)                    |
|   (lattice, primary PQ suite)  | | - SHRINCS stateless fallback,  |
|                                | |   SLH-DSA; SHA-256 only        |
+--------------------------------+ +--------------------------------+

Leaf version 0xc6 is reserved and has no engine in v1 (Spec 03, research).
```

## 4. Prior Art and Relationship

BitAgile does not replace existing community work. It combines several separate proposals into one system. **What BitAgile adds is the integration:** a lifecycle state machine that applies to any suite, the orthogonality invariant (I2), and multi-assumption `P2MR` leaf trees under one address. It did not invent P2MR, legacy-signature sunsets, hash-based Bitcoin signatures, or Seed-Lifting.

Items marked *reported* come from secondary sources and have not been checked against a primary source.

| Work | Status / summary | Relationship to BitAgile |
| :--- | :--- | :--- |
| **BIP-360 (`P2MR`)** [1] | Draft, consensus soft fork; assigned 2024-12-18, latest version 0.12.1 (2026-07-24). Witness v2 output that commits to a 32-byte script-tree Merkle root with no key-path spend. Only leaf version `0xc0` is defined; unknown leaf versions succeed unconditionally, which leaves room for upgrades. It protects against long-exposure attacks. Short-exposure (mempool) protection still needs PQ signatures, which BIP-360 does not define. | The base layer. BitAgile is a **profile on top of BIP-360**: same output format, leaf hashing, and control block (Spec 01 §1). It adds only the semantics of new leaf versions (`0xc8`, `0xca`); `0xc2` is left free for BIP-440/441 and `0xc6` stays reserved. |
| **BIP-361 (Post-Quantum Migration and Legacy Signature Sunset)** [2] | Draft, consensus soft fork; assigned 2026-02-11. Phase A forbids sending to quantum-vulnerable scripts about 160,000 blocks (~3 years) after activation. Phase B, at a flag-day height, requires legacy ECDSA/Schnorr spends to use a quantum-safe rescue protocol based on proving knowledge of a hardened-derivation parent (ZK-STARK and commit/reveal are both discussed). The BIP's own timing for Phase B is inconsistent: the abstract says about 5 years after activation, the table 2 years after Phase A. `P2PK` is deferred to a separate "Hourglass" BIP. It depends on a PQ signature BIP that has not yet been written. | BIP-361 already pairs freezing with rescue. Its Phase A corresponds roughly to drain-only isolation (S1); its Phase B corresponds roughly to bare-signature disablement (S2) with rescue. BitAgile generalizes this from `secp256k1` to **any** suite, including future PQ suites, and adds the canary challenge fast-track (Spec 02 §2.2). BitAgile v1's Commit-Delay-Reveal rescue builds on BIP-361's commit/reveal discussion (Spec 02 §3). |
| **SHRINCS / SHRIMPS** (Blockstream; Jonas Nick et al.) [3][4][5] | Hash-based signatures relying only on SHA-256. SHRINCS is stateful with a static stateless fallback; a draft BIP and `OP_CHECKSHRINCS` exist. SHRIMPS supports multiple stateful devices. Published sizes depend on parameters (see Spec 01 §2). | Occupies the hash-only `0xca` slot. It stays dormant in normal operation and is used when both the elliptic-curve and lattice suites are under the circuit breaker. |
| **NIST FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), FIPS 206 (FN-DSA)** | FIPS 204 and 205 are final (August 2024). FIPS 206 is **draft only**; final publication is *reported* as expected late 2026 to early 2027, and its parameters and encodings may change. | ML-DSA and FN-DSA occupy the stateless lattice `0xc8` slot. SLH-DSA is the stateless hash-based fallback inside `0xca`. Deterministic keygen follows the standardized seed-based interfaces (Spec 01 §3.2). |
| **Seed-ownership ZK recovery demos (Seed-Lifting)** [6][7][8] | bitcoin-dev, April 2026: "Post-Quantum BIP-86 Recovery via zk-STARK Proof of BIP-32 Seed Knowledge". It uses the risc0 zkVM and builds on a 2023 seed-lifting paper `[CITATION NEEDED]`. *Reported* figures for the unoptimized proof of concept on an Apple M4 Max: **~1.7 MB proof, ~55 s to prove, ~1.8 s to verify**. Project Eleven (with Jim Posen) *reportedly* released a recovery prototype in July 2026 that excludes pre-2012 wallets. EIP-8425 (Ethereum) describes a similar seed-to-account recovery proof, *reported* at about 222 KB. | The basis for the seed-preimage rescue (Seed-Lifting), which BitAgile now treats as a **future rescue mechanism**, not part of v1 consensus (Spec 02 §3). BitAgile did not invent this technique. Phase 1 measured it with RISC Zero: a succinct proof of the seed-to-key relation is 223,402 B, 3.41× the 65,536 B cap studied in Spec 03, and verifies in 12.36 ms against a 4 ms target ([`research/stark-spike/README.md`](../../research/stark-spike/README.md)). Neither fits an on-chain budget, so the technique is pursued off chain as a seed-ownership attestation. |
| **Project Eleven** | Quantum-readiness research and tooling for Bitcoin (*reported*). | Related research. See also the recovery prototype above. |
| **Bitcoin Inquisition** | A signet for prototyping proposed consensus changes. | The planned testbed for the BitAgile activation soft fork, after Regtest (Spec 04). |
| **OP_CAT / STARK verification in Script** | Ongoing discussion and prototypes of verifying STARK proofs in Bitcoin Script, for example the StarkWare / Bitcoin Wildlife Sanctuary work. Status not verified here. | Alternative route to on-chain STARK verification. BitAgile's own dedicated-opcode design (`OP_STARK_VERIFY`, Spec 03) is research only and not proposed for v1 (ADR 0001). |

## 5. Threat Model and Security Boundaries

1. **Quantum attacks (Shor and Grover).**
   - The attacker is assumed to have a CRQC that runs Shor's algorithm and can recover the private key from any elliptic-curve public key exposed on chain in polynomial time. This includes keys on reused addresses and keys exposed briefly while a spend waits in the mempool.
   - Grover's algorithm is assumed to give only a square-root speedup against symmetric hash functions, so 256-bit SHA-256 and BLAKE3 retain at least 128 bits of quantum preimage resistance.
2. **Classical and AI-assisted cryptanalysis.**
   - Any public-key scheme with special algebraic structure is assumed to be at risk of a sudden mathematical break. This includes structured lattices over specific rings (NTRU / Module-LWE), supersingular isogenies, and multivariate quadratic systems.
   - The system's security floor rests on **the preimage and collision resistance of a symmetric hash function (SHA-256)**. If every algebraic public-key scheme fails, `0xca` (hash-only signatures) still holds.
3. **Node denial of service and state rollback.**
   - Oversized witnesses or expensive proofs aimed at exhausting a full node's CPU or memory are bounded by the two-dimensional verification budget (witness weight plus `VCU`). See Spec 02 §4.
   - Reuse of one-time keys in stateful hash signatures after a multi-device restore or a backup rollback is prevented by `BIP-AgileHD` device-slot isolation (`SHRIMPS`) and the local monotonic counter lock. See Spec 01 §4.

## 6. Terminology

These terms are used consistently across all BitAgile documents.

| Term | Meaning |
| :--- | :--- |
| weakest-link problem | On a fungible network, security is set by the weakest signature algorithm that consensus still accepts. |
| orthogonal (independent hardness assumptions) | Two leaves are orthogonal if breaking one leaf's hardness assumption does not break the other's. |
| circuit breaker | The per-suite lifecycle mechanism (`S0 → S1 → S2`) that restricts and then disables a compromised suite. |
| drain-only isolation (S1) | A suite may still sign spends, but every non-`OP_RETURN` output of such a transaction must be Witness v2+ (`P2MR`). |
| bare-signature disablement (S2) | Consensus rejects every spend path that relies on the suite's bare signature. Only orthogonal leaves and Commit-Delay-Reveal remain. |
| Commit-Delay-Reveal (CDR) | The v1 S2 rescue for legacy outputs whose public key has not been exposed: commit on chain to the spend, wait a fixed delay, then reveal it (Spec 02 §3.1). |
| seed-preimage rescue (Seed-Lifting) | A zero-knowledge proof that the spender knows the hash preimage (BIP-39 seed / BIP-32 hardened parent) from which an exposed key was derived. A future rescue mechanism; not part of v1 consensus (Spec 02 §3). |
| seed-ownership attestation | The same proof used off chain, with no consensus role, as non-normative evidence of ownership (see I4). |
| transparent failover | The wallet switches spend leaves automatically, without the user changing addresses or moving funds in advance. |
| Algorithm-as-AIR | Research term (Spec 03): verification of a signature algorithm expressed as an arithmetic circuit (AIR) and checked by a proof verifier. Not part of v1. |
| canary challenge | A cryptographic challenge instance committed in consensus parameters. A valid on-chain solution to it triggers the fast-track move to `S2`. |
| Suite Health Manifest | A signed, wallet-side list of the current lifecycle state of each suite. It is advisory, and the consensus state always takes precedence. |
| self-healing change | When a spend uses an `S1` leaf, the wallet sends change to a new `P2MR` address whose tree leaves out the `S1` suite. |

## 7. References

1. BIP-360, "Pay to Merkle Root (P2MR)", Draft. https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
2. BIP-361, "Post-Quantum Migration and Legacy Signature Sunset", Draft. https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki
3. Blockstream, "SHRINCS: 324-byte stateful post-quantum signatures with static backups". https://blog.blockstream.com/shrincs-324-byte-stateful-post-quantum-signatures-with-static-backups/
4. Blockstream, "OP_CHECKSHRINCS: a hash-based signature opcode for post-quantum Bitcoin". https://blog.blockstream.com/op_checkshrincs-a-hash-based-signature-opcode-for-post-quantum-bitcoin/
5. Blockstream, "SHRIMPS: 2.5 KB post-quantum signatures across multiple stateful devices". https://blog.blockstream.com/shrimps-2-5-kb-post-quantum-signatures-across-multiple-stateful-devices/
6. bitcoin-dev mailing list, "Post-Quantum BIP-86 Recovery via zk-STARK Proof of BIP-32 Seed Knowledge", April 2026. https://groups.google.com/g/bitcoindev/c/Q06piCEJhkI
7. EIP-8425 assets (Ethereum seed-to-account recovery proof). https://eips.ethereum.org/assets/eip-8425/
8. 2023 "seed lifting" paper. `[CITATION NEEDED]`
9. NIST FIPS 204, "Module-Lattice-Based Digital Signature Standard" (ML-DSA), August 2024.
10. NIST FIPS 205, "Stateless Hash-Based Digital Signature Standard" (SLH-DSA), August 2024.
11. NIST FIPS 206 (FN-DSA), draft. Not final at the time of writing.
