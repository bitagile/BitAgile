#ifndef BITAGILE_FFI_H
#define BITAGILE_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** C ABI version returned by bitagile_abi_version(). */
#define BITAGILE_ABI_VERSION 1U

/** Hard per-buffer ceiling enforced before constructing any Rust slice (Spec 04 §3.2 rule 2). */
#define BITAGILE_FFI_MAX_SLICE_BYTES 65536U

/** Maximum witness element size inside BitAgile post-quantum leaves (Spec 01 §2.1: 16 KiB). */
#define BITAGILE_MAX_WITNESS_ELEMENT_BYTES 16384U

/** BIP-360 maximum Merkle path depth (0 <= m <= 128 for plain BIP-360; 1 <= m <= 128 for BitAgile). */
#define BITAGILE_MAX_MERKLE_DEPTH 128U

/** Per-block Verification Cost Unit ceiling (Spec 02 §4: 80,000 VCU = 400 ms worst-case). */
#define BITAGILE_MAX_BLOCK_VCU 80000U

/* Deterministic integer status codes (Spec 04 §3.2). */
#define BITAGILE_OK                              0
#define BITAGILE_ERR_PANIC                      (-1)
#define BITAGILE_ERR_NULL_OR_BOUNDS             (-2)
#define BITAGILE_ERR_MALFORMED_CONTROL_BLOCK    (-3)
#define BITAGILE_ERR_MERKLE_ROOT_MISMATCH       (-4)
#define BITAGILE_ERR_UNSUPPORTED_SUITE          (-5)
#define BITAGILE_ERR_SUITE_DISABLED             (-6)
#define BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT    (-7)
#define BITAGILE_ERR_PK_COMMITMENT_MISMATCH     (-8)
#define BITAGILE_ERR_SIG_VERIFICATION_FAILED    (-9)
#define BITAGILE_ERR_VCU_BUDGET_EXCEEDED        (-10)
#define BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS (-11)

/* Leaf version profiles (Spec 01 Draft v0.3.1 / ADR 0002). */
#define BITAGILE_LEAF_PROFILE_DEFAULT        0U /* Canonical v0.3.1: (0xc0 classical, 0xc8 lattice, 0xca hash) */
#define BITAGILE_LEAF_PROFILE_LEGACY_V030    1U /* Legacy v0.3.0 transition: (0xc0 classical, 0xc2 lattice, 0xc4 hash) */
#define BITAGILE_LEAF_PROFILE_BIP441_COMPAT  BITAGILE_LEAF_PROFILE_DEFAULT /* Compatibility alias for (0xc0, 0xc8, 0xca) */

/* Canonical leaf versions & algorithm tags (Spec 01 Draft v0.3.1 / ADR 0002). */
#define BITAGILE_LEAF_CLASSICAL              0xc0U
#define BITAGILE_LEAF_LATTICE_DEFAULT        0xc8U
#define BITAGILE_LEAF_HASH_DEFAULT           0xcaU
#define BITAGILE_LEAF_RESERVED_STARK         0xc6U
#define BITAGILE_LEAF_LATTICE_LEGACY_V030    0xc2U
#define BITAGILE_LEAF_HASH_LEGACY_V030       0xc4U
#define BITAGILE_LEAF_LATTICE_BIP441_COMPAT  0xc8U
#define BITAGILE_LEAF_HASH_BIP441_COMPAT     0xcaU

#define BITAGILE_ALG_TAG_SCHNORR             0x00U
#define BITAGILE_ALG_TAG_MLDSA44             0x03U
#define BITAGILE_ALG_TAG_SLHDSA_SHA2_128S    0x12U

/* Suite lifecycle states (Spec 02 §2.1). */
#define BITAGILE_STATE_ACTIVE_S0             0U
#define BITAGILE_STATE_ISOLATED_S1           1U
#define BITAGILE_STATE_DISABLED_S2           2U

/** Read-only byte slice passed across the C-FFI boundary. */
typedef struct BitAgileByteSlice {
    const uint8_t* ptr;
    size_t len;
} BitAgileByteSlice;

/** Deployment-driven suite lifecycle & leaf-profile configuration. */
typedef struct BitAgilePolicyConfig {
    uint8_t leaf_profile;      /* BITAGILE_LEAF_PROFILE_DEFAULT (0xc8, 0xca) or BITAGILE_LEAF_PROFILE_LEGACY_V030 (0xc2, 0xc4) */
    uint8_t state_classical;   /* S0 / S1 / S2 for 0xc0 secp256k1 */
    uint8_t state_lattice;     /* S0 / S1 / S2 for 0xc8 (or legacy 0xc2) ML-DSA-44 */
    uint8_t state_hash;        /* S0 / S1 / S2 for 0xca (or legacy 0xc4) SLH-DSA-SHA2-128s */
    uint32_t s1_vcu_surcharge; /* Additional VCU charged per S1 input spend (0 = none) */
    uint32_t max_vcu_budget;   /* VCU ceiling (0 defaults to BITAGILE_MAX_BLOCK_VCU = 80,000) */
} BitAgilePolicyConfig;

/** Single Witness v2 P2MR input descriptor for transaction-level validation. */
typedef struct BitAgileTxInputFfi {
    const uint8_t* expected_merkle_root_32;
    const uint8_t* sighash_32;
    const BitAgileByteSlice* witness_items;
    size_t witness_len;
} BitAgileTxInputFfi;

/** Returns BITAGILE_ABI_VERSION (1), or 0 if an internal panic was caught. */
uint32_t bitagile_abi_version(void);

/** Computes BIP-360 TapLeaf hash: TaggedHash("TapLeaf", (leaf_version & 0xfe) || compact_size(len) || script). */
int32_t bitagile_compute_tapleaf_hash(
    uint8_t leaf_version,
    const uint8_t* script_ptr,
    size_t script_len,
    uint8_t* out_hash_32
);

/** Computes lexicographically sorted BIP-360 TapBranch hash: TaggedHash("TapBranch", min(a,b) || max(a,b)). */
int32_t bitagile_compute_tapbranch_hash(
    const uint8_t* left_32,
    const uint8_t* right_32,
    uint8_t* out_hash_32
);

/**
 * Validates a BIP-360 Witness v2 P2MR control block and verifies constant-time Merkle inclusion
 * against the 32-byte Witness v2 program.
 *
 * When allow_depth_zero != 0 (plain BIP-360 v0.13.0 consensus), permits 0 <= m <= 128.
 * When allow_depth_zero == 0 (BitAgile policy / PQC leaves), requires 1 <= m <= 128.
 */
int32_t bitagile_verify_p2mr_root(
    const uint8_t* control_ptr,
    size_t control_len,
    const uint8_t* script_ptr,
    size_t script_len,
    const uint8_t* program_32_ptr,
    uint8_t allow_depth_zero,
    uint8_t* out_leaf_version
);

/**
 * Verifies a BIP-340/342 64-byte (or 65-byte with defined sighash byte) Schnorr signature
 * via agile_primitives::SchnorrSecp256k1Suite, enforcing classical S0/S1/S2 lifecycle state.
 */
int32_t bitagile_verify_schnorr_tapscript(
    const uint8_t* xonly_pk_32,
    const uint8_t* sighash_32,
    const uint8_t* sig_ptr,
    size_t sig_len,
    const BitAgilePolicyConfig* policy,
    uint32_t* out_vcu,
    uint8_t* out_is_s1
);

/**
 * Evaluates OP_CHECKAGILESIG (0xba) inside a BitAgile P2MR leaf (0xc8/0xca default or 0xc2/0xc4 legacy_v030),
 * checking S0/S1/S2 state, constant-time pk_commitment, and FIPS 204 ML-DSA-44 / FIPS 205
 * SLH-DSA-SHA2-128s verification via agile-primitives.
 */
int32_t bitagile_verify_op_checkagilesig(
    uint8_t leaf_version,
    uint8_t alg_tag,
    const uint8_t* pk_commit_ptr,
    size_t pk_commit_len,
    const uint8_t* raw_pk_ptr,
    size_t raw_pk_len,
    const uint8_t* sighash_32,
    const uint8_t* sig_ptr,
    size_t sig_len,
    const BitAgilePolicyConfig* policy,
    uint32_t* out_vcu,
    uint8_t* out_is_s1
);

/**
 * Single-input Witness v2 P2MR verifier (3-element 0xc0 or 4-element 0xc8/0xca / legacy 0xc2/0xc4 witness)
 * delegating directly to agile-p2mr-wallet and agile-primitives.
 */
int32_t bitagile_verify_p2mr_witness(
    const uint8_t* merkle_root_32,
    const uint8_t* sighash_32,
    const BitAgileByteSlice* witness_items,
    size_t witness_len,
    const BitAgilePolicyConfig* policy,
    uint32_t* out_vcu,
    uint8_t* out_is_s1
);

/**
 * Enforces the transaction-level S1 Drain-Only Output Rule:
 * requires >= 1 Witness v2 P2MR output (0x52 0x20 <32B>) and permits only Witness v2 P2MR
 * or OP_RETURN (0x6a ...) outputs across all transaction outputs.
 */
int32_t bitagile_check_s1_drain_outputs(
    const BitAgileByteSlice* outputs_ptr,
    size_t outputs_len
);

/**
 * Full multi-input transaction & VCU budget verifier wrapping agile_p2mr_wallet::verify_agile_transaction
 * with S0/S1/S2 lifecycle enforcement, S1 Drain-Only Output Rule, and <= 80,000 VCU ceiling.
 */
int32_t bitagile_verify_transaction(
    const BitAgileTxInputFfi* inputs_ptr,
    size_t inputs_len,
    const BitAgileByteSlice* outputs_ptr,
    size_t outputs_len,
    const BitAgilePolicyConfig* policy,
    uint32_t* out_total_vcu,
    uint8_t* out_s1_drain_enforced
);

/**
 * FFI safety self-test: when trigger_panic != 0, triggers an intentional Rust panic inside
 * catch_unwind and returns BITAGILE_ERR_PANIC (-1) without unwinding across extern "C".
 */
int32_t bitagile_ffi_self_test_catch_unwind(uint8_t trigger_panic);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* BITAGILE_FFI_H */
