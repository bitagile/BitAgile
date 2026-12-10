# Spec 03: Proof-Virtualized Cryptography and Cross-Input Signature Aggregation (`STARK Crypto-VM`)

- **Status**: Research v0.3.0 (2026-12-11: reclassified as research per ADR 0001; v0.2.1, 2026-12-10, added §5 rule 4, reproducible verifying keys)
- **Updated**: 2026-12-11
- **Depends on**: `Spec 00`, `Spec 01`, `Spec 02`
- **Reference stack**: Plonky3 / Circle STARKs (Mersenne-31 / KoalaBear fields + SHA-256 / Blake3 FRI)

> **Research — not part of the v1 activation proposal.** Phase 1 measured both candidate verifier architectures, and neither meets this profile ([ADR 0001](../adr/0001-stark-verifier-architecture.md), [go/no-go memo](../../research/stark-spike/README.md)). RISC Zero succinct proofs are 223,300–224,260 B (3.41–3.42× the 65,536 B cap), verify in 10.05–12.71 ms against a 4 ms target, use Poseidon2 as the only commitment hash, and have 41.57 bits of proven soundness. The Plonky3 fixed-shape proxy is 9.5–18.9× over the cap. Aggregating 16 ML-DSA-44 signatures costs +275.6% witness bytes versus native `0xc2`. The v1 activation soft fork therefore does not include `0xc6` or `OP_STARK_VERIFY`; `0xc6` stays reserved (Spec 01), and wallets MUST NOT create `0xc6` leaves. The fixed-shape verifier (§2.3 (b)) continues as a research track. This document describes a possible future soft fork. Its body is kept as design history with the Phase 1 measurements, and §5 rule 4 still applies to any future `0xc6`.

## 1. Design rationale: a proof-verifier fork, then algorithms as circuits

The main bottleneck in evolving the Bitcoin protocol is the governance cost of consensus changes. If consensus hard-coded `OP_CHECKFALCON`, `OP_CHECKDILITHIUM`, `OP_CHECKSQISIGN` one after another, every parameter change or newly found weakness would require the network's nodes to upgrade together.

This document studies **proof-virtualized cryptography** under the reserved `leaf_version = 0xc6` (`SUITE_STARK_VM`). If it were ever adopted, the scope of the claim would be:

1. **A separate soft fork is required.** The BitAgile v1 activation fork introduces the `0xc2`/`0xc4` leaf versions, `OP_CHECKAGILESIG`, and the lifecycle state machine (Spec 02), but not `0xc6` (ADR 0001). A later proof-verifier fork would introduce `OP_STARK_VERIFY` (a fixed verifier for a transparent, hash-based STARK with no trusted setup) under `0xc6`.
2. **After that fork, new algorithms are data.** The verification logic of a new signature algorithm (lattice-, code-, multivariate-, or isogeny-based) is expressed as an algebraic intermediate representation (AIR) identified by a 32-byte commitment `air_vk_hash`. Adding such an algorithm as a `0xc6` plugin needs no further consensus change, provided it fits the verifier architecture fixed by the proof-verifier fork (§2.3).
3. **Plug-in use.** A wallet places the new algorithm's `air_vk_hash` in the `0xc6` leaf of a new receive or change `P2MR` output. No miner or full-node upgrade is needed for that output to be protected by the new algorithm. The extended four-leaf default tree with a `0xc6` leaf, removed from Spec 01 in v0.3.0, would become possible again only after such a fork.

What this does **not** remove:

- Lifecycle transitions (`S0 -> S1 -> S2`) for any suite are consensus-rule changes. They are scheduled through version bits or through the canary fast-track that the v1 activation fork commits to in advance (Spec 02 §2.3).
- A change to the `0xc6` verifier itself (new field, hash, or proof system), or a new native `leaf_version` suite, requires another soft fork.

## 2. On-chain fixed verifier kernel (`OP_STARK_VERIFY`)

To keep consensus code small, formally verifiable, and stable over a decade, `OP_STARK_VERIFY` does not implement a general Turing-complete VM. It implements one parameter-locked, deterministic proof verifier (Fixed-Profile FRI Verifier).

### 2.1 Locked parameter set (Consensus Profile `BA-STARK-v1`)

- **Base field**: the 31-bit prime field KoalaBear ($p = 2^{31} - 2^{24} + 1$, 2-adic, efficient radix-2 NTT) or Mersenne-31 ($p = 2^{31} - 1$, Circle FFT), with extension degree $d = 4$ (an extension field of size $\approx 2^{124}$ for challenges). Whether this extension degree is sufficient for the security target below is checked in Phase 1.
- **Hash and random oracle**: Bitcoin-native `SHA-256` (tagged, domain-separated Fiat-Shamir transcript), or `Blake3-256` with audited hardware acceleration. Algebraic hashes (e.g. Poseidon/Rescue), which lack a decade of cryptanalysis, are **not** used for on-chain Merkle commitments, so the kernel's security reduces entirely to conventional symmetric hash functions.
- **Security target**: classical security $\ge 128$ bits; post-quantum (Grover model) security $\ge 100$ bits, using a grinding factor of $16$ bits and a number of FRI queries $Q$ chosen so that total forgery probability is $\le 2^{-128}$.
- **Hard proof-size cap**: a single `OP_STARK_VERIFY` proof is limited to `MAX_STARK_PROOF_BYTES = 65,536` (64 KB). Larger proofs make the script invalid, which prevents memory-allocation overflow attacks. Whether 64 KB is enough for the target workloads (aggregated signatures, Seed-Lifting) is `[UNMEASURED — Phase 1]` `[MEASURED Phase 1: not enough with measured stacks: RISC Zero 223,300–224,260 B (3.4×), Plonky3 wide-trace proxy 622,706–1,241,076 B; see research/stark-spike/README.md]` (see §2.4).

### 2.2 Opcode stack semantics

When the `0xc6` leaf `<air_vk_hash> <account_pk_hash> OP_STARK_VERIFY` executes:

- **Witness stack input**: `[ <proof_bytes>, <public_inputs_header> ]`
- **Verification steps**:
  1. Compute the standard signature digest `sighash` from the transaction context deterministically (compatible with BIP-341 `SigHash`, committing to all inputs, outputs, and the current leaf hash).
  2. Assemble the public statement tuple `statement = (air_vk_hash, account_pk_hash, sighash)`.
  3. If `public_inputs_header` declares the proof a **transaction-level cross-input aggregate proof (CISA-PQ mode)**, collect every input of this transaction routed to `0xc6`, `[(air_vk_hash_0, pk_hash_0), ..., (air_vk_hash_{n-1}, pk_hash_{n-1})]`, as joint public inputs. `<proof_bytes>` is submitted once, in input `0`. Each other aggregated input submits only a 1-byte placeholder witness `0x00` referring to input `0`.
  4. Call the integer-only `ba_stark_verify(vk_descriptor, statement, proof_bytes)`:
     - On `true`, pop the stack elements and push `0x01`.
     - On `false`, abort script execution immediately with `SCRIPT_ERR_STARK_VERIFY_FAILED` (following the `CHECKSIG` fail-fast rule, which blocks probing with invalid proofs).

### 2.3 Verifier Architecture (decided in Phase 1: ADR 0001)

A verifier fixed in consensus can check proofs for arbitrary AIRs only if the circuit's constraints reach it as data. There are two ways to achieve this. `[DECIDED IN PHASE 1: ADR 0001 rejects (a) for consensus, keeps (b) as a research track, and leaves 0xc6 out of v1]`

**(a) zkVM verifier.** The kernel verifies a STARK for a fixed zkVM (a fixed instruction-set AIR). Each signature algorithm is a guest program, and `air_vk_hash` is the program/image hash bound in the public inputs.

**(b) Universal fixed-shape AIR.** Every plugin circuit is compiled into one fixed universal shape (trace width `W <= 64`, constraint degree `<= 3`). Per-circuit constraint selection is committed in preprocessed columns, and `air_vk_hash` commits to those preprocessed columns.

| Criterion | (a) zkVM verifier | (b) Universal fixed-shape AIR |
| :--- | :--- | :--- |
| Verifier code size and auditability | The kernel verifies a fixed zkVM AIR; consensus implicitly depends on the zkVM ISA semantics and its constraint system, which are large to audit | A single small, generic constraint system; the smallest consensus surface, but the universal shape must be designed and audited carefully |
| Proof size | Typically larger (VM execution overhead, often needs recursion to fit the 64 KB cap) `[UNMEASURED — Phase 1]` `[MEASURED Phase 1: 223,300–224,260 B, A/B/C succinct rows]` | Typically smaller for algorithms that fit the shape `[UNMEASURED — Phase 1]` `[MEASURED Phase 1: proxy only: 622,706–1,241,076 B at 2,633 columns (P3/*); W ≤ 64 not measured]` |
| Expressiveness | Any algorithm the VM can run | Only algorithms that compile into `W <= 64`, degree `<= 3`; others need a new shape (a new soft fork) |
| Determinism | Depends on a pinned zkVM version; any VM semantic change is a consensus change | Fully specified by the shape and the profile |
| New trust placed in consensus | Trust in the zkVM design and its toolchain for every guest program | Trust in the universal-shape compiler for each plugin (off-chain; a wrong compile harms only users of that plugin) |

The decision and its rationale are recorded in ADR `docs/adr/0001-stark-verifier-architecture.md`.

### 2.4 Seed-Lifting proofs and the proof-size cap

The seed-preimage rescue relation (Spec 02 §3.2, a future rescue mechanism) requires in-circuit `HMAC-SHA512` derivation and `secp256k1` scalar multiplication. Reported prior art (April 2026 bitcoin-dev zk-STARK BIP-86 recovery PoC, risc0) produces a ~1.7 MB proof that verifies in ~1.8 s. That is about 26 times `MAX_STARK_PROOF_BYTES = 65,536`, and the verification time exceeds the per-block VCU budget (Spec 02 §4). Fitting rescue proofs under the cap requires measured optimization or recursion into the `BA-STARK-v1` profile. This is evaluated in Phase 1 (benchmark C). `[UNMEASURED — Phase 1]` `[MEASURED Phase 1: C1-seed succinct 223,402 B (3.41× cap), 5.05 s prove on L4, 12.36 ms verify on M4 Pro (C/C1-seed_succinct_accel_cuda; P1b review addendum)]`

## 3. Algorithm-as-AIR plugin process

A third-party team that wants to add a new signature algorithm `NewSig` to BitAgile (for example an improved isogeny scheme) delivers three off-chain artifacts. No further consensus coordination would be needed once a proof-verifier fork (not part of v1) is deployed, provided `NewSig` fits the chosen verifier architecture (§2.3).

1. **Write the verification circuit**: use the BitAgile SDK (based on the `Plonky3` AIR interface) to implement `NewSig::verify_in_circuit(pk, msg_hash, sig)`. Under option (b) of §2.3, the circuit is constrained to a trace width `W <= 64` and constraint degree `<= 3` to fit the fixed universal-shape verifier. Under option (a), it is a guest program for the pinned zkVM.
2. **Compute the circuit fingerprint**: how `air_vk_hash` is derived depends on the §2.3 decision.
   - Under option (b): run the circuit compiler to export the fixed preprocessed commitment Merkle root `preprocessed_commit`, and compute `air_vk_hash = TaggedHash("BitAgile/AIR-VK-v1", log_blowup || trace_width || preprocessed_commit)`.
   - Under option (a): `air_vk_hash` is the zkVM program/image hash, possibly wrapped in a BitAgile tagged hash. The exact encoding is defined in the Phase 1 ADR.
   - Under either option, `air_vk_hash` MUST be reproducible by third parties (§5 rule 4).
3. **Publish a wallet plugin package**: publish `(air_vk_hash, prover_wasm_or_native_bin)` together with the build manifest required by §5 rule 4 (source commit, pinned build environment, build command) to an open registry. Once a user enables the plugin, the wallet writes that `air_vk_hash` into the `0xc6` leaf of newly generated change outputs.

## 4. Cross-input signature aggregation (CISA-PQ) and block throughput model

The sharpest economic problem of post-quantum migration is witness size: a single stateless post-quantum signature (`1.5 KB ~ 7.8 KB`) would cut the number of transactions per block by 70% to 95% `[UNMEASURED — Phase 1]`. The `0xc6` kernel supports two levels of aggregation.

### 4.1 Transaction-level aggregation

Consider a transaction that spends $N$ UTXOs belonging to one user or to CoinJoin participants (e.g. exchange consolidation or a large payment, $N \in [4, 64]$):

- **Non-aggregated (native `0xc2` ML-DSA-44)**: witness size grows linearly, $W_{\text{raw}}(N) \approx N \times (1,312 + 2,420 + 65) = 3,797 \cdot N$ bytes (public key and signature sizes from FIPS 204, plus a 65-byte depth-2 control block). At $N = 32$ this is **121.5 KB**.
- **`0xc6` STARK aggregation**: an off-chain recursive or batch prover combines 32 signature verifications into one fixed-size STARK proof of about `28 KB ~ 38 KB` `[UNMEASURED — Phase 1]` `[MEASURED Phase 1: 16 sigs → 224,260 B single receipt (B/mldsa44_16x_succinct_accel_cuda)]`. That amortizes to **about 950 ~ 1,200 bytes** of witness per input `[UNMEASURED — Phase 1]` `[MEASURED Phase 1: 14,016 B/input at N = 16]`, a saving of **68% or more** in block weight compared with native ML-DSA `[UNMEASURED — Phase 1]` `[MEASURED Phase 1: refuted: +275.6% vs native at N = 16]`. The marginal cost per input would fall as $N$ grows, subject to the 64 KB proof cap.

### 4.2 Reserved interface for block-level relay aggregation

The public-input commitment tree of `BA-STARK-v1` uses a composable Merkle forest structure. This keeps open a future option in which miners or relay nodes recursively fold the `0xc6` proofs of hundreds of independent transactions into **one block-level root proof (about 45 KB)** `[UNMEASURED — Phase 1]` when building a block.

- **Hypothesis (to be validated by block-level recursion)**: in a block with 2,000 post-quantum inputs, a ~45 KB root proof would give an average permanent on-chain cost of $\frac{45,000}{2,000} \approx 22.5$ bytes per input `[UNMEASURED — Phase 1]`, which would be smaller than a 64-byte Schnorr signature. This is not a claim. It depends on the root-proof size, on the recursion cost being acceptable to miners, and on a P2P relay protocol that is out of scope for the MVP (Spec 04 §1.2).

## 5. Implementation safety rules (verifier determinism)

1. **No floating point**: the `OP_STARK_VERIFY` kernel MUST use only explicit-width unsigned integer arithmetic (`uint32_t` / `uint64_t`). Any `float` / `double` instruction or operation that depends on platform rounding mode is forbidden, to prevent consensus splits between x86_64 and ARM64 nodes from floating-point differences.
2. **Strictly bounded memory**: peak working memory of a single verifier call MUST be statically bounded at `4 MB` (target; adequacy `[UNMEASURED — Phase 1]` `[MEASURED Phase 1: RISC Zero succinct verifier 2.16–2.33 MiB net on M4 Pro (A/C succinct rows); Plonky3 proxy 12.3–14.2 MiB]`), for example through a preallocated, reused stack/arena buffer. Calling untrusted `malloc` / `Vec::with_capacity` with a length taken from an unvalidated `proof_bytes` header is forbidden.
3. **Non-malleability**: the proof byte stream MUST use canonical encoding. Field elements are checked to be `< p` (non-canonical congruent representations are rejected) and trailing extra bytes, including zero bytes, are an error. This prevents third parties from altering witness bytes and thereby the `wtxid`.
4. **Reproducible verifying keys**: every `air_vk_hash`, and every artifact it commits to (a zkVM guest image under §2.3 option (a), or the preprocessed circuit commitment under option (b)), MUST be reproducible bit for bit by any third party from published inputs:
   - the source at a pinned commit;
   - a pinned, content-addressed build environment (for example a container image referenced by digest), with pinned toolchain and dependency lockfiles;
   - a single documented build command;
   - no dependence on the build machine's paths, hostname, time, locale, CPU features, or GPU.

   Independent builds on at least two different platforms (for example x86_64 Linux and aarch64 macOS) MUST produce the same `air_vk_hash` before a plugin is listed in the registry. Wallets SHOULD refuse to write an `air_vk_hash` into a `0xc6` leaf unless its build manifest is published and the hash was reproduced. The same rule applies to the verifier kernel itself and to the `bitagile-ffi` static library used by consensus nodes.

   *Rationale (Phase 1 finding, 2026-12-10):* a RISC Zero guest built without a containerized build produced different image IDs on Colab and on the reference Mac, because the ELF embedded machine-specific paths. A receipt proved on one machine therefore failed to verify on the other. A verifying key that depends on the build machine would let two honest parties disagree about which program a leaf commits to, and nobody could audit what the key actually verifies. See `.trellis/tasks/12-09-p1a-zkvm-pq-sig-bench/review.md`.
