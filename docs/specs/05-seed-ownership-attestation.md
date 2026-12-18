# Spec 05: Off-Chain Seed-Ownership Attestation Format (`Track P / C5b`)

- **Status**: Draft v0.1.0 (`Track P` off-chain product track; decoupled from BitAgile v1 on-chain consensus per [ADR 0001](../adr/0001-stark-verifier-architecture.md))
- **Date**: 2026-12-16
- **Relation to Spec 03**: [Spec 03](./03-stark-crypto-vm.md) (`0xc6` / `OP_STARK_VERIFY`) is demoted to future on-chain research because current zkVM succinct receipts (`223,402 B`) exceed the `65,536 B` witness cap by `3.41×` and take `10.05–12.71 ms` to verify (`> 4 ms` consensus ceiling). Off-chain verification has no witness-size or `4 ms` consensus ceiling, making C1 Seed-Lifting immediately practical for custody audits, exchange Proof-of-Reserves, inheritance/recovery attestations, and post-quantum migration readiness proofs.

## 1. Purpose & Non-Goals

An **Off-Chain Seed-Ownership Attestation** proves in zero knowledge that a prover controls the 64-byte BIP-39 master seed corresponding to a specific Bitcoin BIP-341 Taproot (`P2TR`, key-path-only) output key `Q`, bound to a fresh verifier-supplied challenge and timestamp, **without revealing the seed, mnemonic, extended private key (`xprv`), or signing an on-chain transaction**.

### Non-Goals & Scope Boundaries

1. **Not a consensus spending path**: Attestations defined here are verified off chain by auditors, custodians, counterparties, or migration portals. They never enter Bitcoin script or block validation.
2. **Client-side proving only (hard privacy boundary)**: The 64-byte BIP-39 seed MUST NEVER leave the holder's local device. Delegated/cloud proving services are strictly forbidden for live custody seeds.
3. **Single-seed HD custody only**: This relation covers standard BIP-32/BIP-39/BIP-86 single-seed HD wallets (with at least one hardened derivation step). Multi-party computation (MPC), FROST/MuSig2 threshold custody, and multi-seed script-path multisig (`P2WSH` / Tapscript) have no single master seed and require a separate relation out of scope for v0.1.0.
4. **No BIP-39 PBKDF2 in the guest**: Proving from the 64-byte BIP-39 seed (`C1-seed`, `981,268` user cycles, `2` segments) rather than from the 2,048-iteration PBKDF2-HMAC-SHA512 mnemonic (`C2-mnemonic`, `63.8 M` cycles, `65` segments) is cryptographically sufficient: a quantum adversary cannot invert `HMAC-SHA512` from an exposed `secp256k1` public key.

## 2. Proven Statement (Guest Relation `C1-seed`)

The reference RISC Zero `3.1.0` guest program (`research/stark-spike/zkvm/methods/seed-lift-accel/src/main.rs`) proves knowledge of a private 64-byte `seed` such that, for public inputs `(target_output_key, challenge_digest, path)`:

1. **Hardened-path enforcement**: `path` contains at least one hardened BIP-32 index (`idx >= 0x8000_0000`), preventing unhardened public-key child derivation forgery.
2. **BIP-32 master & child derivation**:
   - `(k_0, c_0) = HMAC-SHA512(key = "Bitcoin seed", msg = seed)`
   - For each `idx` in `path`: compute `(I_L, I_R) = HMAC-SHA512(c, 0x00 || k || be32(idx))` if hardened, or `HMAC-SHA512(c, sec1_compressed(k * G) || be32(idx))` if normal; update `k = (k + I_L) mod n` (asserting `I_L != 0` and `k != 0`), `c = I_R`.
3. **BIP-341 Taproot key-path-only tweak**:
   - `P = k * G`; if `P` has odd Y (`0x03`), negate `P` to `P_even`.
   - `t = tagged_hash("TapTweak", x(P_even))` where `tagged_hash(tag, m) = SHA256(SHA256(tag) || SHA256(tag) || m)`.
   - `Q = P_even + t * G` (asserting `Q` is not the point at infinity).
4. **Output key binding**: `x(Q) == target_output_key`.
5. **Journal commitment**: The guest commits the packed byte vector `(target_output_key || challenge_digest || le32(path.len()) || le32(path[0]) || ...)` to the receipt journal.

## 3. Wire Format & Journal Schema

### 3.1 Packed Guest Journal (`68 + 4 * path_len` bytes)

The guest commits raw little-endian bytes via `env::commit_slice` (exact layout in `research/stark-spike/zkvm/methods/seed-lift-accel/src/main.rs`):

| Offset | Length (B) | Field | Encoding | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `32` | `target_output_key` | Raw big-endian x-only | BIP-341 tweaked Taproot output key `x(Q)` (matches the 32-byte witness program of a `bc1p...` / `tb1p...` address). |
| `32` | `32` | `challenge_digest` | Raw 32-byte SHA-256 | Occupies the guest's `sighash` slot. Binds the proof to a verifier-issued challenge, timestamp, and attestation context (see §3.2). |
| `64` | `4` | `path_len` | `u32` little-endian | Number of BIP-32 derivation indices (e.g., `5` for `m/86'/0'/0'/0/0`). |
| `68` | `4 * path_len` | `path[i]` | `u32` little-endian each | BIP-32 derivation indices (`0x8000_0000` bit set for hardened steps). |

For a standard 5-level BIP-86 path (`m/86'/0'/0'/0/0`), the journal is exactly **`88 bytes`**.

### 3.2 Domain-Separated Challenge Digest (`challenge_digest`)

To prevent cross-protocol replay (including replaying an off-chain attestation as a different verifier's challenge or re-using a stale audit snapshot), the 32-byte `challenge_digest` placed into the guest `sighash` slot MUST be computed as a BIP-340-style tagged hash:

```text
tag_hash         = SHA256("BitAgile/SeedAttest/v1")
challenge_digest = SHA256(
    tag_hash || tag_hash ||
    verifier_nonce_32b ||
    issued_at_unix_le64 ||
    expires_at_unix_le64 ||
    SHA256(context_utf8)
)
```

- `verifier_nonce_32b`: 32 bytes of fresh CSPRNG entropy generated by the verifier (or a recent Bitcoin block hash + verifier salt for public Proof-of-Reserves snapshots).
- `issued_at_unix_le64` / `expires_at_unix_le64`: 64-bit unsigned little-endian Unix timestamps bounding attestation validity.
- `context_utf8`: UTF-8 string identifying the relying party and purpose (e.g., `"bitagile-por:exchange.example:2026-12-16"`).

### 3.3 Versioned JSON Attestation Envelope (`bitagile.seed-attest.v1`)

An attestation artifact exchanged between holder and verifier is a self-contained UTF-8 JSON document:

```json
{
  "schema": "bitagile.seed-attest.v1",
  "prover_stack": {
    "name": "risc0-zkvm",
    "version": "3.1.0",
    "proof_kind": "succinct",
    "image_id": "31ff20e1bf74b01629c55c6b165a2af6539622d68b3c87b049a8a9b459c135b9"
  },
  "statement": {
    "network": "mainnet",
    "address": "bc1p...",
    "target_output_key": "<64-char lowercase hex>",
    "derivation_path": "m/86'/0'/0'/0/0",
    "challenge": {
      "verifier_nonce": "<64-char lowercase hex>",
      "issued_at_unix": 1797408000,
      "expires_at_unix": 1797494400,
      "context": "bitagile-por:example:2026-12-16",
      "challenge_digest": "<64-char lowercase hex>"
    }
  },
  "receipt": {
    "encoding": "bincode-base64",
    "bytes_len": 223402,
    "sha256": "<64-char lowercase hex>",
    "data": "<base64-encoded RISC Zero succinct Receipt>"
  }
}
```

## 4. Verifier Acceptance Algorithm

A verifier MUST reject the attestation unless **all** of the following checks pass in order:

1. **Schema & allowlisted ImageID**: `schema == "bitagile.seed-attest.v1"`, `prover_stack.proof_kind == "succinct"`, and `prover_stack.image_id` matches an allowlisted reproducible build of `seed_lift_accel` (`31ff20e1bf74b01629c55c6b165a2af6539622d68b3c87b049a8a9b459c135b9` in RISC Zero `3.1.0`).
2. **Receipt integrity**: Base64-decode `receipt.data`, verify `len == receipt.bytes_len` and `SHA256(raw) == receipt.sha256`, and deserialize the RISC Zero `Receipt`.
3. **Cryptographic proof verification**: Call `receipt.verify(allowlisted_image_id)`.
4. **Journal decoding & consistency**: Decode the packed journal (§3.1) and assert:
   - `journal.target_output_key == statement.target_output_key` (and matches the Bech32m witness v1 program of `statement.address`).
   - `journal.path` matches `statement.derivation_path` and contains at least one hardened step (`>= 0x8000_0000`).
   - Recompute `expected_challenge_digest` from `statement.challenge` (§3.2) and assert `journal.challenge_digest == expected_challenge_digest`.
5. **Freshness & nonce uniqueness**: Verify `statement.challenge.verifier_nonce` was issued by this verifier (and not previously consumed), and `issued_at_unix <= now <= expires_at_unix`.
6. **Optional chain check**: For Proof-of-Reserves, confirm on a local Bitcoin full node that `statement.address` holds the claimed unspent UTXO balance at the snapshot height.

## 5. Measured Performance & Soundness Caveats

| Prover Hardware & Backend | Proof Kind | Proof Size | Journal | Prove Time | Verify Time (M4 Pro) | Verifier Net RSS | Source Row (`results.csv`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| NVIDIA L4 GPU (`local-cuda`) | Succinct | `223,402 B` | `88 B` | `5.05 s` | `12.36 ms` (`23.06 ms` Xeon) | `5.00 MiB` (Xeon) | `C/C1-seed_succinct_accel_cuda` |
| Apple M4 Pro 20-core Metal GPU (`local-metal`) | Succinct | `223,402 B` | `88 B` | `149.27 s` (`2.49 min`) | `11.14 ms` | `2.39 MiB` | `C/C1-seed_succinct_accel_metal` |
| Apple M4 Pro CPU-only (`ipc`, 2-seg proxy) | Succinct | `223,402 B` | `88 B` | `111.26 s` (`C2-pbkdf-1`) | `10.08 ms` | `2.16 MiB` | `C/C2-pbkdf-1_succinct_accel` |

### Cryptographic Caveats

- **RISC Zero 3.1.0 soundness floor**: RISC Zero 3.1.0's default succinct STARK uses BabyBear extension-4 with Poseidon2 commitments (`97.14`-bit toy-model conjectured, `74.88`-bit strict, `41.57`-bit proven soundness). This is adequate for short-lived, challenge-bound off-chain attestations where a verifier enforces freshness (`expires_at_unix`), but verifiers requiring `>= 100`-bit proven post-quantum soundness should track upstream STARK parameter upgrades.
- **No Groth16 wrapping**: Wrapping the succinct STARK in Groth16 is explicitly prohibited in `bitagile.seed-attest.v1` because Groth16 relies on pairing-friendly elliptic curves (vulnerable to Shor's algorithm) and a trusted setup.
- **Derivation path privacy**: Revealing `path` in the journal exposes which account/index slot was attested (though not the `xpub`, `xprv`, or sibling keys). Future v0.2.0 revisions may hash `path` with a blinding salt if path privacy is required.

## 6. Reference CLI Implementation

The reference prover and verifier CLI are implemented in `research/stark-spike/zkvm/host` (`src/attest.rs` + `src/main.rs`):

```bash
# Build with Apple Silicon Metal (or --features cuda on NVIDIA GPUs, or --features prove on CPU):
cd research/stark-spike/zkvm
cargo build --release -p host --features metal

# 1. Generate a local attestation using the zero-secret BIP-86 test vector (or --seed-hex <128-hex> locally):
./target/release/host attest \
  --test-vector \
  --network mainnet \
  --path "m/86'/0'/0'/0/0" \
  --nonce-hex 4242424242424242424242424242424242424242424242424242424242424242 \
  --context "bitagile-por:demo:2026-12-16" \
  --issued-at 1797408000 \
  --expires-at 1797494400 \
  --out /tmp/bitagile_spec05_demo.json

# 2. Verify the attestation envelope against Spec 05 §4 (schema, ImageID, SHA-256, STARK verify, Bech32m P2TR, challenge & expiry):
./target/release/host verify-attest /tmp/bitagile_spec05_demo.json \
  --expected-nonce 4242424242424242424242424242424242424242424242424242424242424242 \
  --expected-context "bitagile-por:demo:2026-12-16" \
  --now-unix 1797408060
```

### Standalone Lightweight Verifier (`bitagile-verify-attest`) & Stdin Seed Input

For auditors, exchanges, and relying parties who do not need the Metal/CUDA prover or guest ELF build toolchain, `research/stark-spike/zkvm/verifier` provides a standalone prover-free verifier binary (`bitagile-verify-attest`, `risc0-zkvm` verifier-only `std` feature) with optional Spec 05 §4 step 6 Bitcoin Core JSON-RPC (`scantxoutset`) balance verification:

```bash
cd research/stark-spike/zkvm

# Build standalone prover-free verifier (no Metal/CUDA/methods guest build):
cargo build --release -p bitagile-seed-attest-verifier

# Verify offline (or add --rpc-addr 127.0.0.1:8332 --rpc-cookie ~/.bitcoin/.cookie --min-balance-sats 100000):
./target/release/bitagile-verify-attest /tmp/bitagile_spec05_demo.json \
  --expected-nonce 4242424242424242424242424242424242424242424242424242424242424242 \
  --expected-context "bitagile-por:demo:2026-12-16" \
  --now-unix 1797408060

# Pipe a live 64-byte hex seed via stdin (avoids exposing secrets in shell history or ps):
printf '%s' "$BIP39_SEED_HEX" | ./target/release/host attest --seed-stdin --network mainnet ...
```
