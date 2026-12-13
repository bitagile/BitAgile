# Spec 02: Three-State Cryptographic Circuit Breaker and Legacy-Output Rescue

- **Status**: Draft v0.3.1
- **Updated**: 2026-12-13
- **Change note (v0.3.1)**: per ADR 0002, default P2MR post-quantum leaf versions are renumbered from `(0xc2, 0xc4)` to `(0xc8, 0xca)` so `0xc2` remains free for BIP-440/441.
- **Change note (v0.3.0)**: per ADR 0001, the S2 rescue paths are an orthogonal leaf or Commit-Delay-Reveal; Seed-Lifting becomes a future mechanism; the §3.4 exception is widened; the `0xc6` VCU row is removed.
- **Depends on**: `Spec 00`, `Spec 01`
- **Related standards**: BIP-9 / Speedy Trial, BIP-360, BIP-361
- **Related decisions**: [`docs/adr/0001-stark-verifier-architecture.md`](../adr/0001-stark-verifier-architecture.md), [`docs/adr/0002-p2mr-leaf-version-renumbering.md`](../adr/0002-p2mr-leaf-version-renumbering.md)

## 1. Motivation: the weakest-link problem for a fungible currency

All BTC in circulation is fungible. While any broken signature algorithm (for example a future broken `secp256k1`, or a lattice scheme with a discovered flaw) is still accepted unconditionally by consensus, an attacker can steal from dormant outputs that have not migrated. This includes the large early-era `P2PK` holdings with exposed public keys (commonly estimated at about 1.7 million BTC `[CITATION NEEDED]`). The result would be heavy market selling pressure and a loss of confidence in ownership.

Cryptographic agility therefore needs two capabilities: adding new algorithms (each through its own soft fork that reuses the suite registry, Spec 00), and retiring compromised algorithms through a lifecycle circuit breaker that preserves a spend path for every legitimate holder who has one. The single exception, outputs with no rescue path, is defined in §3.4 and corresponds to the exception stated in Spec 00, Invariant I4.

## 2. Three-state suite lifecycle state machine

Consensus and mempool policy track a three-valued state `State(suite) in { S0, S1, S2 }` for each registered `leaf_version`. Legacy output types (`P2PK` / `P2PKH` / `P2WPKH` / `P2TR` key path) are tracked the same way.

```text
                     [dimension-reduction attack found / quantum milestone warning]
         +-----------------------------------------------------------+
         |                                                           v
+-----------------+                                        +-------------------+
|   S0 · Active   |                                        |   S1 · Isolated   |
|  unrestricted   |                                        | drain-only (S1)   |
+-----------------+                                        +---------+---------+
         ^                                                           |
         |  funds moved to a new P2MR output with orthogonal         | [practical break imminent /
         |  safe leaves (0xc0 / 0xc8 / 0xca)                         |  isolation window expires]
         |                                                           v
+--------+--------+  orthogonal backup leaf spend, or legacy-output  +-------------------+
|  S0' · Upgraded | <----------------------------------------------- |   S2 · Disabled   |
|  new safe state |  Commit-Delay-Reveal (unexposed keys, §3.1)      | bare-signature    |
+-----------------+                                                  | disablement (S2)  |
                                                                     +-------------------+
```

### 2.1 Transition rules and validation semantics

| State | Trigger | Input validation rule | Output constraint |
| :--- | :--- | :--- | :--- |
| **`S0` (Active)** | Default state | The suite verifies signatures and unlocks UTXOs normally | None |
| **`S1` (Isolated)** | Cryptographic-warning deployment activates (e.g. estimated attacker capability nears a threshold, or estimated security drops below 100 bits) | The suite may still sign to spend existing UTXOs, with an additional `sigops`/VCU surcharge to discourage leaving funds in place | **Drain-only rule**: every non-`OP_RETURN` output of a transaction that contains any `S1` input **MUST** be a Witness v2+ (`P2MR`) script. Funds MUST NOT flow back to `P2PK` / `P2PKH` / `P2WPKH` / `P2TR` |
| **`S2` (Disabled)** | Emergency disable height reached, or the canary fast-track (§2.2) locks in | **All bare-public-key / bare-signature spend paths of the suite are rejected**: legacy ECDSA/Schnorr key-path spends, and spends through the compromised `leaf_version`, fail with `SCRIPT_ERR_SUITE_DISABLED`. The only exception is the reveal step of a matured Commit-Delay-Reveal commitment (§3.1) | Only two spend paths remain: <br>1. A non-disabled orthogonal leaf in the same `P2MR` tree (e.g. a `0xc8` lattice leaf or a `0xca` hash leaf); <br>2. **Commit-Delay-Reveal** (§3.1) for legacy outputs whose public key has not been exposed. Its reveal transaction is subject to the drain-only output rule. Outputs with neither path are covered by §3.4 |

### 2.2 Dual-speed activation

Gradual deprecation and a sudden zero-day break need different timelines:

- **Scheduled sunset**: following the BIP-361 model, after a standard version-bits deployment locks in, fixed block windows apply (example values: `+52,560` blocks, about 1 year, to enter `S1`; then `+105,120` blocks, about 2 years, to enter `S2`). For comparison, BIP-361 Phase A uses about 160,000 blocks (~3 years) after activation. The BitAgile window lengths are parameters, not final values.
- **Canary challenge fast-track**: the consensus parameters embed a canary challenge, a hard cryptographic instance for the suite (for example a public key generated with known test parameters and no seed, or a low-rank lattice challenge instance). A valid on-chain proof that solves the canary is objective evidence that a practical break exists. After a fixed grace period (e.g. `2,016` blocks, about 14 days, during which escape transactions get top mempool priority), nodes automatically move the suite from `S0`/`S1` to `S2` without a further deployment.

### 2.3 Consensus requirements per transition

The lifecycle machinery is introduced by the single BitAgile activation soft fork (see Spec 00). Moving an existing suite between states tightens validation rules, so each transition is a consensus-rule change. The activation fork commits in advance to the mechanism that schedules it, so retiring a suite needs no new BIP. Adding a suite is different: it needs its own soft fork, which reuses the registry and the lifecycle framework.

| Transition | Consensus-level requirement |
| :--- | :--- |
| `S0 -> S1` | A version-bits deployment per suite (scheduled sunset), whose effect is predefined by the activation fork: the drain-only output rule plus the VCU surcharge |
| `S1 -> S2` | Either the scheduled height fixed by the same deployment, or the canary fast-track: a valid canary solution confirmed on chain plus the fixed grace period. The canary instances and grace period are committed in the activation fork |
| `S0 -> S2` (direct) | Canary fast-track only |
| Adding a new `alg_tag` to an existing leaf version, or a new native `leaf_version` suite (`0xcc..0xfe`) | A new soft fork |
| Giving meaning to the reserved `0xc6` leaf version (a proof verifier; Spec 03, research) | A new soft fork. Not part of v1 (ADR 0001) |

## 3. Legacy-output rescue in `S2`

Some legacy outputs (`P2PKH`, `P2WPKH`, `P2SH`, `P2WSH`, `P2TR`, ...) will not have migrated to `P2MR` before `S2`. After `S2`, a conventional signature that reveals the `secp256k1` public key can be seen in the mempool by a quantum mempool sniper, who derives the private key and replaces the transaction with a higher fee (RBF).

v1 consensus handles these outputs by key exposure:

- **Public key not yet exposed** (hash-type outputs never spent from and whose script was never revealed): Commit-Delay-Reveal, §3.1.
- **Public key already exposed on chain** (`P2PK`, `P2TR` key path, reused hash-type addresses, revealed scripts): no v1 rescue path; see §3.4.

A zero-knowledge seed-preimage rescue (Seed-Lifting, §3.2) would also cover HD-derived exposed outputs, but it needs an on-chain proof verifier. It is not part of v1 consensus.

### 3.1 Commit-Delay-Reveal (v1 rescue path)

Commit-Delay-Reveal (CDR) lets the holder of an unexposed legacy output spend it after `S2` without a quantum attacker being able to front-run the spend. The approach follows the commit/reveal rescue discussed in BIP-361. This section is design-level; parameters and encodings are `[TBD]`.

1. **Commit.** The holder builds, but does not broadcast, the reveal transaction `R`. `R` spends the legacy outpoint and pays only to `P2MR` outputs (drain-only rule, §2.1). The holder then publishes a commitment transaction carrying `C = TaggedHash("BitAgile/CDR-v1", outpoint || txid(R))` `[TBD: tag and encoding]`. The commitment transaction is funded from a separate `P2MR` output spent through a non-disabled leaf, so the legacy key is not used and not revealed.
2. **Delay.** The commitment must reach a depth of `CDR_DELAY` blocks `[TBD]` before a matching reveal is valid. A commitment may also expire after `CDR_EXPIRY` blocks `[TBD]`.
3. **Reveal.** The holder broadcasts `R`. Under `S2`, a bare-signature spend of a legacy output is valid only if a matured commitment for `(outpoint, txid(R))` exists in the chain.

**Why it resists a quantum attacker.** The public key first appears when `R` is broadcast, after the commitment has matured. An attacker who derives the private key from `R` can only create a new commitment at that point, and it matures `CDR_DELAY` blocks later. `CDR_DELAY` must be long enough that `R` confirms first. Because `txid(R)` commits to `R`'s inputs and outputs, the attacker cannot reuse the holder's commitment for a different destination.

**Limits.**

- CDR protects only keys that are unknown to the attacker before the commitment matures. It cannot protect a key that is already exposed: the attacker can commit as early as the holder can. Consensus MUST therefore refuse CDR reveals for outputs whose key is exposed on chain (§3.4). For script types that expose the key by construction (`P2PK`, `P2TR` key path) this is a script-type check. For hash-type outputs whose key or script was revealed by an earlier spend, detection needs exposure tracking by nodes `[TBD: mechanism, e.g. a snapshot at the S2 height]`.
- Exposure outside the chain (a leaked xpub, a key shown to a third party) is invisible to consensus. Holders in that position are exposed in practice and should migrate during `S0`/`S1`.
- The commitment costs one extra transaction and needs a funded `P2MR` output.

### 3.2 Future rescue mechanism: zero-knowledge seed-preimage rescue (Seed-Lifting)

*This subsection and §3.3 describe a possible future rescue mechanism. It is not part of v1 consensus (ADR 0001); it would need a soft fork that adds an on-chain proof verifier (Spec 03, research).*

Shor's algorithm breaks the elliptic-curve discrete logarithm (recovering `k` from `P = k * G`). It does not invert symmetric hash functions such as the BIP-39 `PBKDF2-HMAC-SHA512` and the BIP-32 hardened derivation `HMAC-SHA512`.

If the wallet was derived from a BIP-39 mnemonic or a BIP-32 master seed through at least one hardened step, an attacker who recovers the scalar `k` from an exposed public key `P` still cannot recover the upstream `HMAC-SHA512` seed preimage `S`, assuming HMAC-SHA512 preimage resistance holds (Grover gives at most a square-root speedup). A seed-preimage proof would therefore also rescue HD-derived outputs whose key is already exposed, which CDR cannot.

#### Rescue relation $\mathcal{R}_{\text{rescue}}$

The legitimate holder generates a STARK proof $\pi_{\text{rescue}}$ offline:

- **Public inputs**:
  - The UTXO being rescued: `outpoint = (txid, vout)` and its locking commitment `target_addr_bytes` (e.g. the 20-byte `HASH160(P)` or the 32-byte Taproot output key `Q`).
  - The binding hash of this rescue transaction: `sighash_all`. It commits to the new post-quantum `P2MR` output and the fee, so a mempool observer cannot replace the destination.
- **Private witness (never published)**:
  - The BIP-39 seed / BIP-32 root extended key `(seed, master_chain_code)`.
  - A derivation path `[i_1, i_2, ..., i_d]` containing at least one **hardened** step (`index >= 2^{31}`).
- **In-circuit constraints**:
  1. Starting from `seed`, perform `HMAC-SHA512` derivation along `[i_1, ..., i_d]`, with at least one hardened step that does not depend on a public-key input, producing the leaf private scalar `k`.
  2. Compute the elliptic-curve scalar multiplication `P = k * G` in the circuit.
  3. Check that `P`, after the standard address hash or Taproot tweak, equals the public `target_addr_bytes`.
  4. Absorb `sighash_all` into the Fiat-Shamir transcript, binding the proof to the chosen destination.

Under a future proof-verifier soft fork, a full node would check $\pi_{\text{rescue}}$ with that verifier and then allow the funds to move to the new `P2MR` output. No elliptic-curve signature and no new public key would appear on chain.

### 3.3 Prior art and Phase 1 measurements

Seed-Lifting is not a BitAgile invention. A 2023 "seed lifting" paper introduced the approach. In April 2026, a bitcoin-dev post ("Post-Quantum BIP-86 Recovery via zk-STARK Proof of BIP-32 Seed Knowledge", https://groups.google.com/g/bitcoindev/c/Q06piCEJhkI) presented an unoptimized risc0 zkVM proof of concept. On an Apple M4 Max it reportedly takes ~55 s to prove, produces a ~1.7 MB proof, and takes ~1.8 s to verify. BIP-361 already includes a rescue rationale based on knowledge of a hardened-derivation parent key, and discusses both ZK-STARK and commit/reveal rescue. A future BitAgile rescue fork would place Seed-Lifting under the VCU budget (§4) and the generic S0/S1/S2 lifecycle.

Phase 1 measured the relation of §3.2 in RISC Zero 3.1.0 (ADR 0001; `research/stark-spike/README.md`):

- The succinct receipt for the seed-based relation is 223,402 B, 3.41× `MAX_STARK_PROOF_BYTES = 65,536` (Spec 03 §2.1) (`C/C1-seed_succinct_accel_cuda`).
- It proves in 5.05 s on an NVIDIA L4 GPU (same row) and verifies in 12.36 ms on the reference Mac (P1b review addendum), against a 4 ms per-proof target.
- The stack's only commitment hash is Poseidon2, and its proven soundness is 41.57 bits (ADR 0001).

The rescue proof therefore does not fit an on-chain verifier today. The same proof is viable off chain as a seed-ownership attestation (`research/stark-spike/README.md`, Q1), which is not part of consensus.

### 3.4 Exception to Invariant I4: Outputs Without a Rescue Path

Spec 00, Invariant I4 states that deprecation is non-confiscatory, with one explicit exception. This section defines that exception.

*Changed in v0.3.0 (ADR 0001).* Earlier drafts limited the exception to non-HD `P2PK` outputs. That narrower scope applied only while an on-chain ZK seed-preimage rescue was in scope. Without that rescue, the exception covers every exposed output that was not migrated.

**Scope.** Outputs that meet both of the following:

1. The public key is already exposed on chain: `P2PK` outputs, `P2TR` key-path outputs, reused hash-type addresses whose key has been revealed, and `P2SH`/`P2WSH` outputs whose script (and therefore its keys) has been revealed;
2. The output was not migrated (spent to a `P2MR` output) before the suite entered `S2`.

Whether the key was derived from an HD seed does not matter in v1.

**Rule.** When the suite enters `S2`, these outputs become unspendable (frozen).

**Rationale.** After `S2`, these outputs have no spend path that a quantum attacker cannot also produce. A signature proves knowledge of `k`, which the attacker can derive from the exposed key. Commit-Delay-Reveal cannot help, because the attacker already knows the key and can commit as early as the holder. Leaving these outputs spendable would let an attacker take them and sell them. Because BTC is fungible, the inflation-like supply shock and the loss of confidence harm every holder, not only the owners of these outputs. The freeze trades the confiscation of outputs nobody can distinguish from an attacker for the integrity of all other holdings.

**Mitigations.**

1. **Migration window.** `S1`'s drain-only window, with a long scheduled-sunset period (§2.2), is the primary migration path. Holders keep the full `S0` and `S1` windows to move funds with an ordinary spend.
2. **A freeze is not a burn.** Frozen outputs stay in the UTXO set. A later soft fork that adds a rescue verifier (for example the seed-preimage rescue of §3.2) can restore a spending path for HD-derived outputs.

*Non-normative.* Holders can create off-chain seed-ownership attestations today (`research/stark-spike/README.md`). Such attestations could serve as evidence in support of a later rescue fork. They have no consensus effect.

**Relation to BIP-361.** BIP-361 likewise has no rescue for `P2PK`, because no known knowledge asymmetry exists for it, and defers `P2PK` handling to a separate "Hourglass" BIP. BitAgile could adopt Hourglass-style handling for this class if that proposal matures. Until then, the freeze applies.

## 4. Two-dimensional VCU and witness-weight DoS model

Post-quantum algorithms differ widely in signature size and CPU verification cost (`SLH-DSA` is large and hash-heavy; `FN-DSA` is small and fast). An attacker could exploit that asymmetry to build slow-to-verify blocks. BitAgile enforces two independent per-block budgets:

1. **Byte weight budget (unchanged 4,000,000 WU limit)**: all agile witness data keeps the SegWit witness discount (`1 WU` per witness byte, `4 WU` per non-witness byte), so existing fee estimators keep working.
2. **Verification cost budget (Verification Cost Units, `VCU`; per-block limit `80,000 VCU`)**:
   - **Definition**: **1 VCU = 5 µs** of worst-case single-core verification time on the reference machine (the reference machine is specified in Phase 1).
   - **Bound**: `80,000 VCU × 5 µs = 400 ms`. Worst-case single-core verification time for all VCU-metered operations in a full block is at most 400 ms on the reference machine, by construction.
   - **Per-operation cost**: `VCU(op) >= ceil(worst_case_µs(op) / 5)`. Values may be set above this floor as a conservative margin.

| Verification operation | Per-op `VCU` | Max per block (`floor(80,000 / VCU)`) | Estimated worst-case time, single core `[UNMEASURED — Phase 1]` |
| :--- | :--- | :--- | :--- |
| `0xc0` Schnorr (`secp256k1`) | `10 VCU` | 8,000 | ~35 µs EC double-scalar multiplication (floor 7 VCU; 10 kept as margin) |
| `0xc8` `FN-DSA-512` / `1024` | `10 VCU` / `20 VCU` | 8,000 / 4,000 | ~30–65 µs integer NTT polynomial check across both parameter sets (10 VCU requires FN-DSA-512 worst case ≤ 50 µs) |
| `0xc8` `ML-DSA-44` / `65` | `15 VCU` / `25 VCU` | 5,333 / 3,200 | ~50–85 µs matrix-vector NTT check across both parameter sets (15 VCU requires ML-DSA-44 worst case ≤ 75 µs) |
| `0xca` `SHRIMPS` / `SHRINCS` | `60 VCU` | 1,333 | ~150–300 µs, thousands of SHA-256 chain hashes |

Notes:

- **Arithmetic check**: for every row, `max_per_block × VCU <= 80,000` (8,000×10, 4,000×20, 5,333×15 = 79,995, 3,200×25, and 1,333×60 = 79,980 are all at or below 80,000).
- **Proof verifiers (future)**: a future proof-verifier leaf (`0xc6`, Spec 03, research) would need its own measured cost class. Phase 1 measured 10.05–12.71 ms per RISC Zero succinct verification and 14.1–26.8 ms for the Plonky3 proxy (ADR 0001), well above a single 800 VCU (4 ms) slot.
- **`SLH-DSA-SHA2-128s` (`0xca`, `alg_tag = 0x12`)** has no assigned cost yet `[UNMEASURED — Phase 1]`. It MUST be assigned one before activation, using the same rule.
- All per-operation timings above are estimates. They are replaced by measured values on the reference machine in Phase 1, and every `VCU` value is recomputed from those measurements with the rule above.
