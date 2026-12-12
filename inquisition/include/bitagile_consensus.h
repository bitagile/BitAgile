#ifndef BITAGILE_CONSENSUS_H
#define BITAGILE_CONSENSUS_H

#include "bitagile_ffi.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace bitagile {

/** Serialized witness stack for a single transaction input. */
struct WitnessStack {
    std::vector<std::vector<uint8_t>> items;
};

/** Minimal consensus input view used by Inquisition ConnectBlock / VerifyWitnessProgram hooks. */
struct ConsensusTxInput {
    std::vector<uint8_t> prevout_script_pubkey;
    uint8_t sighash_32[32];
    WitnessStack witness;
};

/** Minimal consensus transaction view for transaction & block-level validation. */
struct ConsensusTransaction {
    bool is_coinbase{false};
    std::vector<ConsensusTxInput> vin;
    std::vector<std::vector<uint8_t>> vout_script_pubkeys;
};

/** Result of transaction or block consensus evaluation. */
struct ConsensusResult {
    bool ok{false};
    int32_t ffi_code{BITAGILE_OK};
    uint32_t consumed_vcu{0};
    bool s1_drain_enforced{false};
    std::string reject_reason;
};

/** Returns true iff `spk` is a 34-byte Witness v2 P2MR scriptPubKey: `OP_2 (0x52) OP_PUSHBYTES_32 (0x20) <32B>`. */
inline bool IsWitnessV2P2mrScriptPubKey(const std::vector<uint8_t>& spk) noexcept {
    return spk.size() == 34 && spk[0] == 0x52 && spk[1] == 0x20;
}

/** Returns true iff `leaf_version` is an active BitAgile post-quantum leaf under `policy`. */
inline bool IsActiveAgilePqcLeafVersion(uint8_t leaf_version, const BitAgilePolicyConfig& policy) noexcept {
    if (policy.leaf_profile == BITAGILE_LEAF_PROFILE_BIP441_COMPAT) {
        return leaf_version == BITAGILE_LEAF_LATTICE_BIP441_COMPAT ||
               leaf_version == BITAGILE_LEAF_HASH_BIP441_COMPAT;
    }
    return leaf_version == BITAGILE_LEAF_LATTICE_DEFAULT ||
           leaf_version == BITAGILE_LEAF_HASH_DEFAULT;
}

/** Maps deterministic FFI error codes to Inquisition consensus reject strings. */
inline const char* RejectReasonForFfiError(int32_t code) noexcept {
    switch (code) {
        case BITAGILE_OK:
            return "";
        case BITAGILE_ERR_PANIC:
            return "bitagile-ffi-internal-panic";
        case BITAGILE_ERR_NULL_OR_BOUNDS:
            return "bad-witness-bounds";
        case BITAGILE_ERR_MALFORMED_CONTROL_BLOCK:
            return "bad-p2mr-control-block";
        case BITAGILE_ERR_MERKLE_ROOT_MISMATCH:
            return "witness-program-mismatch";
        case BITAGILE_ERR_UNSUPPORTED_SUITE:
            return "bad-bitagile-suite";
        case BITAGILE_ERR_SUITE_DISABLED:
            return "mandatory-script-verify-flag-failed (SuiteDisabled)";
        case BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT:
            return "InvalidS1DrainOutput";
        case BITAGILE_ERR_PK_COMMITMENT_MISMATCH:
            return "bad-bitagile-pk-commitment";
        case BITAGILE_ERR_SIG_VERIFICATION_FAILED:
            return "mandatory-script-verify-flag-failed (SignatureVerificationFailed)";
        case BITAGILE_ERR_VCU_BUDGET_EXCEEDED:
            return "bad-blk-vcu";
        case BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS:
        default:
            return "bad-p2mr-script-or-witness";
    }
}

/**
 * Evaluates a single Witness v2 P2MR input under either:
 * - Part (a) plain BIP-360 v0.13.0 (`bitagile_active == false`, `0 <= m <= 128`), or
 * - Part (b) BitAgile Signet consensus (`bitagile_active == true`, delegating 100% of
 *   cryptography and Merkle verification to `libbitagile_verify.a`).
 */
inline ConsensusResult EvaluateWitnessV2Input(
    const ConsensusTxInput& input,
    bool p2mr_active,
    bool bitagile_active,
    bool discourage_upgradable_taproot_version,
    const BitAgilePolicyConfig& policy
) {
    if (!IsWitnessV2P2mrScriptPubKey(input.prevout_script_pubkey)) {
        return {false, BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS, 0, false, "not-witness-v2-p2mr"};
    }
    if (!p2mr_active) {
        return {true, BITAGILE_OK, 0, false, ""};
    }

    const auto& raw_items = input.witness.items;
    if (raw_items.empty()) {
        return {false, BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS, 0, false, "witness-program-empty"};
    }

    // Strip optional BIP-341 annex (tag 0x50) when >= 2 stack items exist.
    size_t effective_count = raw_items.size();
    if (effective_count >= 2 && !raw_items.back().empty() && raw_items.back()[0] == 0x50) {
        effective_count -= 1;
    }
    if (effective_count < 2) {
        return {false, BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS, 0, false, "p2mr-annex-only-or-too-few-items"};
    }

    const auto& control = raw_items[effective_count - 1];
    const auto& script = raw_items[effective_count - 2];
    const uint8_t* program_32 = input.prevout_script_pubkey.data() + 2;

    uint8_t leaf_version = 0;
    const uint8_t allow_depth_zero = (!bitagile_active ||
        (!control.empty() && (control[0] & 0xfeU) == BITAGILE_LEAF_CLASSICAL)) ? 1U : 0U;

    const int32_t root_rc = bitagile_verify_p2mr_root(
        control.empty() ? static_cast<const uint8_t*>(&leaf_version) : control.data(),
        control.empty() ? 0 : control.size(),
        script.empty() ? static_cast<const uint8_t*>(&leaf_version) : script.data(),
        script.size(),
        program_32,
        allow_depth_zero,
        &leaf_version
    );
    if (root_rc != BITAGILE_OK) {
        return {false, root_rc, 0, false, RejectReasonForFfiError(root_rc)};
    }

    // Classical 0xc0 leaf path (BIP-360 v0.13.0 tapscript).
    if (leaf_version == BITAGILE_LEAF_CLASSICAL) {
        // Check 520-byte push ceiling on 0xc0 witness items.
        for (size_t i = 0; i + 2 < effective_count; ++i) {
            if (raw_items[i].size() > 520) {
                return {false, BITAGILE_ERR_NULL_OR_BOUNDS, 0, false, "push-size"};
            }
        }
        // Standard 34-byte 0x20 <32B xonly_pk> OP_CHECKSIG (0xac).
        if (script.size() == 34 && script[0] == 0x20 && script[33] == 0xac) {
            if (effective_count != 3) {
                return {false, BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS, 0, false, "cleanstack-or-missing-sig"};
            }
            const auto& sig = raw_items[0];
            if (sig.empty()) {
                return {false, BITAGILE_ERR_SIG_VERIFICATION_FAILED, 0, false, "eval-false-empty-sig"};
            }
            BitAgilePolicyConfig eff_policy = policy;
            if (!bitagile_active) {
                eff_policy.state_classical = BITAGILE_STATE_ACTIVE_S0;
                eff_policy.s1_vcu_surcharge = 0;
            }
            uint32_t vcu = 0;
            uint8_t is_s1 = 0;
            const int32_t sig_rc = bitagile_verify_schnorr_tapscript(
                script.data() + 1,
                input.sighash_32,
                sig.data(),
                sig.size(),
                &eff_policy,
                &vcu,
                &is_s1
            );
            if (sig_rc != BITAGILE_OK) {
                return {false, sig_rc, 0, false, RejectReasonForFfiError(sig_rc)};
            }
            return {true, BITAGILE_OK, bitagile_active ? vcu : 0U, is_s1 != 0, ""};
        }
        return {false, BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS, 0, false, "unsupported-tapscript-in-minimal-harness"};
    }

    // BitAgile post-quantum leaf path (0xc2/0xc4 or 0xc8/0xca).
    if (bitagile_active && IsActiveAgilePqcLeafVersion(leaf_version, policy)) {
        if (control.size() < 33) {
            return {false, BITAGILE_ERR_MALFORMED_CONTROL_BLOCK, 0, false, "bitagile-pqc-requires-depth-ge-1"};
        }
        if (effective_count != 4) {
            return {false, BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS, 0, false, "bitagile-pqc-witness-count"};
        }
        if (script.size() != 36 || script[0] != 0x01 || script[2] != 0x20 || script[35] != 0xba) {
            return {false, BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS, 0, false, "bitagile-pqc-leaf-template"};
        }
        const uint8_t alg_tag = script[1];
        const uint8_t* pk_commit_32 = script.data() + 3;
        const auto& sig = raw_items[0];
        const auto& raw_pk = raw_items[1];

        uint32_t vcu = 0;
        uint8_t is_s1 = 0;
        const int32_t pq_rc = bitagile_verify_op_checkagilesig(
            leaf_version,
            alg_tag,
            pk_commit_32,
            32,
            raw_pk.empty() ? &alg_tag : raw_pk.data(),
            raw_pk.size(),
            input.sighash_32,
            sig.empty() ? &alg_tag : sig.data(),
            sig.size(),
            &policy,
            &vcu,
            &is_s1
        );
        if (pq_rc != BITAGILE_OK) {
            return {false, pq_rc, 0, false, RejectReasonForFfiError(pq_rc)};
        }
        return {true, BITAGILE_OK, vcu, is_s1 != 0, ""};
    }

    // Unknown upgradable leaf version under BIP-360:
    if (discourage_upgradable_taproot_version) {
        return {false, BITAGILE_ERR_UNSUPPORTED_SUITE, 0, false, "discourage-upgradable-taproot-version"};
    }
    return {true, BITAGILE_OK, 0, false, ""};
}

/**
 * Validates a full Signet transaction through `bitagile-ffi`, enforcing `S0/S1/S2` suite states,
 * the transaction-level `S1` Drain-Only Output Rule (`InvalidS1DrainOutput`), and VCU accounting.
 */
inline ConsensusResult ValidateSignetTransaction(
    const ConsensusTransaction& tx,
    bool p2mr_active,
    bool bitagile_active,
    const BitAgilePolicyConfig& policy
) {
    if (tx.is_coinbase) {
        return {true, BITAGILE_OK, 0, false, ""};
    }
    if (tx.vin.empty()) {
        return {false, BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS, 0, false, "bad-txns-vin-empty"};
    }

    // Prepare FFI output slices once for S1 drain-only validation.
    static const uint8_t kEmptyByte = 0;
    std::vector<BitAgileByteSlice> out_slices;
    out_slices.reserve(tx.vout_script_pubkeys.size());
    for (const auto& spk : tx.vout_script_pubkeys) {
        out_slices.push_back(BitAgileByteSlice{
            spk.empty() ? &kEmptyByte : spk.data(),
            spk.size()
        });
    }

    uint32_t tx_vcu = 0;
    bool tx_has_s1 = false;

    for (const auto& txin : tx.vin) {
        const auto in_res = EvaluateWitnessV2Input(txin, p2mr_active, bitagile_active, false, policy);
        if (!in_res.ok) {
            return in_res;
        }
        if (in_res.s1_drain_enforced) {
            tx_has_s1 = true;
        }
        const uint32_t cap = (policy.max_vcu_budget == 0) ? BITAGILE_MAX_BLOCK_VCU : policy.max_vcu_budget;
        if (in_res.consumed_vcu > cap || tx_vcu > cap - in_res.consumed_vcu) {
            return {false, BITAGILE_ERR_VCU_BUDGET_EXCEEDED, tx_vcu + in_res.consumed_vcu, tx_has_s1, "bad-blk-vcu"};
        }
        tx_vcu += in_res.consumed_vcu;
    }

    if (bitagile_active && tx_has_s1) {
        const BitAgileByteSlice dummy_slice{&kEmptyByte, 0};
        const int32_t drain_rc = bitagile_check_s1_drain_outputs(
            out_slices.empty() ? &dummy_slice : out_slices.data(),
            out_slices.size()
        );
        if (drain_rc != BITAGILE_OK) {
            return {false, drain_rc, tx_vcu, true, RejectReasonForFfiError(drain_rc)};
        }
    }

    return {true, BITAGILE_OK, tx_vcu, tx_has_s1, ""};
}

/**
 * Validates a full Signet block (`ConnectBlock` simulation), enforcing per-transaction consensus
 * rules plus the atomic block-wide `80,000 VCU` ceiling (`bad-blk-vcu`).
 */
inline ConsensusResult ConnectSignetBlock(
    const std::vector<ConsensusTransaction>& block_txs,
    bool p2mr_active,
    bool bitagile_active,
    const BitAgilePolicyConfig& policy
) {
    std::atomic<uint64_t> block_vcu{0};
    const uint64_t block_cap = (policy.max_vcu_budget == 0) ? BITAGILE_MAX_BLOCK_VCU : policy.max_vcu_budget;
    bool any_s1_drain = false;

    for (const auto& tx : block_txs) {
        const auto tx_res = ValidateSignetTransaction(tx, p2mr_active, bitagile_active, policy);
        if (!tx_res.ok) {
            return tx_res;
        }
        if (tx_res.s1_drain_enforced) {
            any_s1_drain = true;
        }
        const uint64_t updated = block_vcu.fetch_add(tx_res.consumed_vcu, std::memory_order_relaxed) + tx_res.consumed_vcu;
        if (bitagile_active && updated > block_cap) {
            return {
                false,
                BITAGILE_ERR_VCU_BUDGET_EXCEEDED,
                static_cast<uint32_t>(updated),
                any_s1_drain,
                "bad-blk-vcu"
            };
        }
    }

    return {true, BITAGILE_OK, static_cast<uint32_t>(block_vcu.load()), any_s1_drain, ""};
}

} // namespace bitagile

#endif /* BITAGILE_CONSENSUS_H */
