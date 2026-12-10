# Spec 02: Three-State Cryptographic Circuit Breaker and Legacy-Output Rescue

- **Status**: Draft v0.2.0
- **Updated**: 2026-12-09
- **Depends on**: `Spec 00`, `Spec 01`
- **Related standards**: BIP-9 / Speedy Trial, BIP-360, BIP-361

## 1. Motivation: the weakest-link problem for a fungible currency

All BTC in circulation is fungible. While any broken signature algorithm (for example a future broken `secp256k1`, or a lattice scheme with a discovered flaw) is still accepted unconditionally by consensus, an attacker can steal from dormant outputs that have not migrated. This includes the large early-era `P2PK` holdings with exposed public keys (commonly estimated at about 1.7 million BTC `[CITATION NEEDED]`). The result would be heavy market selling pressure and a loss of confidence in ownership.

Cryptographic agility therefore needs two capabilities: adding new algorithms, and retiring compromised algorithms through a lifecycle circuit breaker that preserves a spend path for every legitimate holder who has one. The single exception, outputs with no rescue path, is defined in §3.4 and corresponds to the exception stated in Spec 00, Invariant I4.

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
         |  safe leaves + STARK-virtualized leaf                     |  isolation window expires]
         |                                                           v
+--------+--------+   orthogonal backup leaf spend / seed-preimage   +-------------------+
|  S0' · Upgraded | <----------------------------------------------- |   S2 · Disabled   |
|  new safe state |                 rescue (Seed-Lifting)            | bare-signature    |
+-----------------+                                                  | disablement (S2)  |
                                                                     +-------------------+
```

### 2.1 Transition rules and validation semantics

| State | Trigger | Input validation rule | Output constraint |
| :--- | :--- | :--- | :--- |
| **`S0` (Active)** | Default state | The suite verifies signatures and unlocks UTXOs normally | None |
| **`S1` (Isolated)** | Cryptographic-warning deployment activates (e.g. estimated attacker capability nears a threshold, or estimated security drops below 100 bits) | The suite may still sign to spend existing UTXOs, with an additional `sigops`/VCU surcharge to discourage leaving funds in place | **Drain-only rule**: every non-`OP_RETURN` output of a transaction that contains any `S1` input **MUST** be a Witness v2+ (`P2MR`) script. Funds MUST NOT flow back to `P2PK` / `P2PKH` / `P2WPKH` / `P2TR` |
| **`S2` (Disabled)** | Emergency disable height reached, or the canary fast-track (§2.2) locks in | **All bare-public-key / bare-signature spend paths of the suite are rejected**: legacy ECDSA/Schnorr key-path spends, and spends through the compromised `leaf_version`, fail with `SCRIPT_ERR_SUITE_DISABLED` | Only two spend paths remain: <br>1. An uncompromised orthogonal `S0` leaf in the same `P2MR` tree (e.g. a `0xc4` hash leaf or a `0xc6` STARK leaf); <br>2. A **ZK-STARK seed-preimage rescue (Seed-Lifting) transaction** for legacy single-algorithm outputs (§3). Outputs with neither path are covered by §3.4 |

### 2.2 Dual-speed activation

Gradual deprecation and a sudden zero-day break need different timelines:

- **Scheduled sunset**: following the BIP-361 model, after a standard version-bits deployment locks in, fixed block windows apply (example values: `+52,560` blocks, about 1 year, to enter `S1`; then `+105,120` blocks, about 2 years, to enter `S2`). For comparison, BIP-361 Phase A uses about 160,000 blocks (~3 years) after activation. The BitAgile window lengths are parameters, not final values.
- **Canary challenge fast-track**: the consensus parameters embed a canary challenge, a hard cryptographic instance for the suite (for example a public key generated with known test parameters and no seed, or a low-rank lattice challenge instance). A valid on-chain proof that solves the canary is objective evidence that a practical break exists. After a fixed grace period (e.g. `2,016` blocks, about 14 days, during which escape transactions get top mempool priority), nodes automatically move the suite from `S0`/`S1` to `S2` without a further deployment.

### 2.3 Consensus requirements per transition

The lifecycle machinery is introduced by the single BitAgile activation soft fork (see Spec 00). After activation, new algorithms can be added as `0xc6` plugins without consensus changes (Spec 03). Moving an existing suite between states is a different matter: each transition tightens validation rules, so each one is a consensus-rule change. The activation fork commits in advance to the mechanism that schedules it.

| Transition | Consensus-level requirement |
| :--- | :--- |
| `S0 -> S1` | A version-bits deployment per suite (scheduled sunset), whose effect is predefined by the activation fork: the drain-only output rule plus the VCU surcharge |
| `S1 -> S2` | Either the scheduled height fixed by the same deployment, or the canary fast-track: a valid canary solution confirmed on chain plus the fixed grace period. The canary instances and grace period are committed in the activation fork |
| `S0 -> S2` (direct) | Canary fast-track only |
| Adding a new `0xc6` plugin algorithm | None (Spec 03) |
| Adding a new native `leaf_version` suite (`0xc8..0xfe`) | A new soft fork |

## 3. Seed-preimage rescue (Seed-Lifting) for exposed legacy outputs

Some legacy outputs (`P2PKH`, `P2WPKH`, `P2TR`, ...) will not have migrated to `P2MR` before `S2`. After `S2`, a conventional signature that reveals the `secp256k1` public key can be seen in the mempool by a quantum mempool sniper, who derives the private key and replaces the transaction with a higher fee (RBF).

In `S2`, BitAgile enables a **zero-knowledge seed-preimage rescue transaction** verified by the `OP_STARK_VERIFY` kernel. The spender never reveals a public key or signature on chain.

### 3.1 Why a quantum attacker cannot forge a rescue proof

Shor's algorithm breaks the elliptic-curve discrete logarithm (recovering `k` from `P = k * G`). It does not invert symmetric hash functions such as the BIP-39 `PBKDF2-HMAC-SHA512` and the BIP-32 hardened derivation `HMAC-SHA512`.

If the wallet was derived from a BIP-39 mnemonic or a BIP-32 master seed through at least one hardened step, an attacker who recovers the scalar `k` from an exposed public key `P` still cannot recover the upstream `HMAC-SHA512` seed preimage `S`, assuming HMAC-SHA512 preimage resistance holds (Grover gives at most a square-root speedup).

### 3.2 Zero-knowledge rescue relation $\mathcal{R}_{\text{rescue}}$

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

A full node checks $\pi_{\text{rescue}}$ with the same `0xc6` STARK verifier kernel and then allows the funds to move to the new `P2MR` output. No elliptic-curve signature and no new public key appears on chain.

### 3.3 Prior art

Seed-Lifting is not a BitAgile invention. A 2023 "seed lifting" paper introduced the approach. In April 2026, a bitcoin-dev post ("Post-Quantum BIP-86 Recovery via zk-STARK Proof of BIP-32 Seed Knowledge", https://groups.google.com/g/bitcoindev/c/Q06piCEJhkI) presented an unoptimized risc0 zkVM proof of concept. On an Apple M4 Max it reportedly takes ~55 s to prove, produces a ~1.7 MB proof, and takes ~1.8 s to verify. BIP-361 already includes a rescue rationale based on knowledge of a hardened-derivation parent key, and discusses both ZK-STARK and commit/reveal rescue. BitAgile's contribution is narrower: it places the rescue under the shared `0xc6` verifier, the VCU budget (§4), and the generic S0/S1/S2 lifecycle.

The reported prototype numbers are far outside BitAgile's limits. A ~1.7 MB proof is about 26 times `MAX_STARK_PROOF_BYTES = 65,536` (Spec 03 §2.4), and a ~1.8 s verification exceeds the entire per-block budget in §4. See the open question in §4.

### 3.4 Exception to Invariant I4: Outputs Without a Rescue Path

Spec 00, Invariant I4 states that deprecation is non-confiscatory, with one explicit exception. This section defines that exception.

**Scope.** Outputs that meet all of the following:

1. The public key is already exposed on chain (e.g. `P2PK` outputs, or reused addresses whose key has been revealed);
2. The key was generated randomly and not derived from an HD seed, so no upstream hash preimage exists and §3 cannot be applied (chiefly early `P2PK` outputs from 2009–2011);
3. The output was not migrated through the two-step hash-timelocked `Commit-Delay-Reveal` procedure before the suite entered `S2`.

**Rule.** When the suite enters `S2`, these outputs become unspendable (frozen).

**Rationale.** After `S2`, these outputs have no spend path that a quantum attacker cannot also produce: a signature proves knowledge of `k`, which the attacker can derive from the exposed key, and no seed preimage exists to prove instead. Leaving them spendable would let an attacker take them and sell them. Because BTC is fungible, the inflation-like supply shock and the loss of confidence harm every holder, not only the owners of these outputs. The freeze trades the confiscation of outputs nobody can distinguish from an attacker for the integrity of all other holdings.

**Mitigation.** Holders keep the full `S0` and `S1` windows (§2.2) to migrate, either with an ordinary spend or with `Commit-Delay-Reveal`.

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
| `0xc2` `FN-DSA-512` / `1024` | `10 VCU` / `20 VCU` | 8,000 / 4,000 | ~30–65 µs integer NTT polynomial check across both parameter sets (10 VCU requires FN-DSA-512 worst case ≤ 50 µs) |
| `0xc2` `ML-DSA-44` / `65` | `15 VCU` / `25 VCU` | 5,333 / 3,200 | ~50–85 µs matrix-vector NTT check across both parameter sets (15 VCU requires ML-DSA-44 worst case ≤ 75 µs) |
| `0xc4` `SHRIMPS` / `SHRINCS` | `60 VCU` | 1,333 | ~150–300 µs, thousands of SHA-256 chain hashes |
| `0xc6` `OP_STARK_VERIFY` | `800 VCU` (fixed, per proof) `[UNMEASURED — Phase 1]` `[MEASURED Phase 1: RISC Zero 3.1.0 succinct verify 10.05 ms on M4 Pro (results.csv A/mldsa44_1x_succinct_accel), 12.36–12.71 ms for B/C receipts; Plonky3 proxy 14.1–26.8 ms (P3/*); see docs/adr/0001]` | 100 proofs (each may aggregate multiple inputs) | ~2–4 ms FRI Merkle verification |

Notes:

- **Arithmetic check**: for every row, `max_per_block × VCU <= 80,000` (8,000×10, 4,000×20, 5,333×15 = 79,995, 3,200×25, 1,333×60 = 79,980, and 100×800 are all at or below 80,000).
- **Amortized STARK cost**: a proof that aggregates `N` inputs costs `800 / N` VCU per input (e.g. 25 VCU per input at `N = 32`). The achievable `N` per proof within the proof-size cap is `[UNMEASURED — Phase 1]` `[MEASURED Phase 1: RISC Zero succinct seal is constant (222,668 B); no N fits the cap; at N = 16, 14,016 B/input vs 3,732 B native (B/mldsa44_16x_succinct_accel_cuda)]`.
- **`SLH-DSA-SHA2-128s` (`0xc4`, `alg_tag = 0x12`)** has no assigned cost yet `[UNMEASURED — Phase 1]`. It MUST be assigned one before activation, using the same rule.
- **Open question (Phase 1): Seed-Lifting proof cost.** The reported 2026 seed-knowledge STARK prototype verifies in ~1.8 s (§3.3), which would exceed the entire 400 ms block budget. Rescue proofs (§3) therefore need either (a) a dedicated, measured cost class with its own bound, or (b) recursion that compresses them into the bounded `BA-STARK-v1` verifier profile so they cost the standard `800 VCU`. Phase 1 decides which.
- All per-operation timings above are estimates. They are replaced by measured values on the reference machine in Phase 1, and every `VCU` value is recomputed from those measurements with the rule above.
