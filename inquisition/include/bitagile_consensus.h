#ifndef BITAGILE_CONSENSUS_H
#define BITAGILE_CONSENSUS_H

#include "bitagile_ffi.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <sstream>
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

/** Orthogonal cryptographic suite family identifiers for Signet runtime scheduling. */
enum class SuiteKind : uint8_t {
    Classical = 0,
    Lattice = 1,
    Hash = 2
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

/** Human-readable lifecycle state string for RPC telemetry (`getbitagileinfo`). */
inline const char* LifecycleStateName(uint8_t state) noexcept {
    switch (state) {
        case BITAGILE_STATE_ACTIVE_S0:
            return "S0_ACTIVE";
        case BITAGILE_STATE_ISOLATED_S1:
            return "S1_ISOLATED";
        case BITAGILE_STATE_DISABLED_S2:
        default:
            return "S2_DISABLED";
    }
}

/**
 * Per-suite scheduled sunset heights and canary fast-track state (Spec 02 §2.3).
 *
 * All heights use `-1` to indicate "unscheduled / not yet triggered".
 */
struct SuiteSchedule {
    int32_t s1_height{-1};
    int32_t s2_height{-1};
    bool has_canary{false};
    std::array<uint8_t, 32> canary_pk_commit{};
    int32_t canary_grace_blocks{2016};
    int32_t canary_triggered_height{-1};

    int32_t EffectiveS2Height() const noexcept {
        int32_t canary_s2 = -1;
        if (has_canary && canary_triggered_height >= 0) {
            const int64_t sum = static_cast<int64_t>(canary_triggered_height) +
                                static_cast<int64_t>(canary_grace_blocks);
            canary_s2 = (sum > 2147483647LL) ? 2147483647 : static_cast<int32_t>(sum);
        }
        if (s2_height >= 0 && canary_s2 >= 0) {
            return std::min(s2_height, canary_s2);
        }
        return (s2_height >= 0) ? s2_height : canary_s2;
    }

    uint8_t StateAtHeight(int32_t height) const noexcept {
        if (height < 0) {
            return BITAGILE_STATE_ACTIVE_S0;
        }
        const int32_t eff_s2 = EffectiveS2Height();
        if (eff_s2 >= 0 && height >= eff_s2) {
            return BITAGILE_STATE_DISABLED_S2;
        }
        if (s1_height >= 0 && height >= s1_height) {
            return BITAGILE_STATE_ISOLATED_S1;
        }
        return BITAGILE_STATE_ACTIVE_S0;
    }
};

namespace detail {

inline bool ParseSuiteName(const std::string& name, SuiteKind& out) noexcept {
    if (name == "classical" || name == "0xc0" || name == "secp256k1") {
        out = SuiteKind::Classical;
        return true;
    }
    if (name == "lattice" || name == "0xc2" || name == "0xc8" || name == "mldsa44") {
        out = SuiteKind::Lattice;
        return true;
    }
    if (name == "hash" || name == "0xc4" || name == "0xca" || name == "slhdsa") {
        out = SuiteKind::Hash;
        return true;
    }
    return false;
}

inline bool ParseSignedHeight(const std::string& tok, int32_t& out) noexcept {
    if (tok.empty()) return false;
    size_t idx = 0;
    bool neg = false;
    if (tok[0] == '-') {
        neg = true;
        idx = 1;
        if (idx == tok.size()) return false;
    }
    int64_t acc = 0;
    for (; idx < tok.size(); ++idx) {
        char c = tok[idx];
        if (c < '0' || c > '9') return false;
        acc = acc * 10 + (c - '0');
        if (acc > 2147483647LL) return false;
    }
    int64_t signed_val = neg ? -acc : acc;
    if (signed_val < -1) return false;
    out = static_cast<int32_t>(signed_val);
    return true;
}

inline bool ParseHex32(const std::string& hex, std::array<uint8_t, 32>& out) noexcept {
    if (hex.size() != 64) return false;
    auto nib = [](char c, uint8_t& v) noexcept -> bool {
        if (c >= '0' && c <= '9') { v = static_cast<uint8_t>(c - '0'); return true; }
        if (c >= 'a' && c <= 'f') { v = static_cast<uint8_t>(10 + (c - 'a')); return true; }
        if (c >= 'A' && c <= 'F') { v = static_cast<uint8_t>(10 + (c - 'A')); return true; }
        return false;
    };
    for (size_t i = 0; i < 32; ++i) {
        uint8_t hi = 0;
        uint8_t lo = 0;
        if (!nib(hex[2 * i], hi) || !nib(hex[2 * i + 1], lo)) return false;
        out[i] = static_cast<uint8_t>((hi << 4U) | lo);
    }
    return true;
}

inline std::vector<std::string> SplitColon(const std::string& s) {
    std::vector<std::string> parts;
    size_t start = 0;
    while (true) {
        size_t pos = s.find(':', start);
        if (pos == std::string::npos) {
            parts.push_back(s.substr(start));
            break;
        }
        parts.push_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    return parts;
}

} // namespace detail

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

    if (leaf_version == BITAGILE_LEAF_CLASSICAL) {
        for (size_t i = 0; i + 2 < effective_count; ++i) {
            if (raw_items[i].size() > 520) {
                return {false, BITAGILE_ERR_NULL_OR_BOUNDS, 0, false, "push-size"};
            }
        }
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

/**
 * Runtime height-indexed & canary-reactive Signet schedule table (Sprint 4'A).
 *
 * Parses `-bitagilelifecycle`, `-bitagileleafprofile`, `-bitagiles1surcharge`, and `-bitagilecanary`,
 * resolves `BitAgilePolicyConfig` at block height `h`, detects confirmed on-chain canary solutions,
 * and rolls back canary triggers cleanly on `DisconnectBlock`.
 */
class LifecycleScheduleTable {
public:
    uint8_t leaf_profile{BITAGILE_LEAF_PROFILE_DEFAULT};
    uint32_t s1_vcu_surcharge{0};
    uint32_t max_vcu_budget{BITAGILE_MAX_BLOCK_VCU};
    SuiteSchedule classical{};
    SuiteSchedule lattice{};
    SuiteSchedule hash{};

    SuiteSchedule& ScheduleFor(SuiteKind kind) noexcept {
        switch (kind) {
            case SuiteKind::Classical:
                return classical;
            case SuiteKind::Lattice:
                return lattice;
            case SuiteKind::Hash:
            default:
                return hash;
        }
    }

    const SuiteSchedule& ScheduleFor(SuiteKind kind) const noexcept {
        switch (kind) {
            case SuiteKind::Classical:
                return classical;
            case SuiteKind::Lattice:
                return lattice;
            case SuiteKind::Hash:
            default:
                return hash;
        }
    }

    /** Parses `-bitagileleafprofile=default|bip441compat`. */
    bool ParseLeafProfileArg(const std::string& arg) noexcept {
        if (arg == "default") {
            leaf_profile = BITAGILE_LEAF_PROFILE_DEFAULT;
            return true;
        }
        if (arg == "bip441compat") {
            leaf_profile = BITAGILE_LEAF_PROFILE_BIP441_COMPAT;
            return true;
        }
        return false;
    }

    /** Parses `-bitagiles1surcharge=<0..1000>`. */
    bool ParseS1SurchargeArg(const std::string& arg) noexcept {
        int32_t val = 0;
        if (!detail::ParseSignedHeight(arg, val) || val < 0 || val > 1000) {
            return false;
        }
        s1_vcu_surcharge = static_cast<uint32_t>(val);
        return true;
    }

    /** Parses `-bitagilelifecycle=<suite>:<s1_height>:<s2_height>`. */
    bool ParseLifecycleArg(const std::string& arg) {
        const auto parts = detail::SplitColon(arg);
        if (parts.size() != 3) return false;
        SuiteKind kind{};
        int32_t s1_h = -1;
        int32_t s2_h = -1;
        if (!detail::ParseSuiteName(parts[0], kind) ||
            !detail::ParseSignedHeight(parts[1], s1_h) ||
            !detail::ParseSignedHeight(parts[2], s2_h)) {
            return false;
        }
        if (s1_h >= 0 && s2_h >= 0 && s2_h < s1_h) {
            return false;
        }
        SuiteSchedule& dst = ScheduleFor(kind);
        dst.s1_height = s1_h;
        dst.s2_height = s2_h;
        return true;
    }

    /** Parses `-bitagilecanary=<suite>:<64_hex_pk_commit_or_xonly_pk>:<grace_blocks>`. */
    bool ParseCanaryArg(const std::string& arg) {
        const auto parts = detail::SplitColon(arg);
        if (parts.size() != 3) return false;
        SuiteKind kind{};
        std::array<uint8_t, 32> commit{};
        int32_t grace = 0;
        if (!detail::ParseSuiteName(parts[0], kind) ||
            !detail::ParseHex32(parts[1], commit) ||
            !detail::ParseSignedHeight(parts[2], grace) ||
            grace < 0) {
            return false;
        }
        SuiteSchedule& dst = ScheduleFor(kind);
        dst.has_canary = true;
        dst.canary_pk_commit = commit;
        dst.canary_grace_blocks = grace;
        dst.canary_triggered_height = -1;
        return true;
    }

    /** Computes the deterministic `BitAgilePolicyConfig` in effect at block `height`. */
    BitAgilePolicyConfig ResolvePolicyAtHeight(int32_t height) const noexcept {
        return BitAgilePolicyConfig{
            leaf_profile,
            classical.StateAtHeight(height),
            lattice.StateAtHeight(height),
            hash.StateAtHeight(height),
            s1_vcu_surcharge,
            max_vcu_budget
        };
    }

    /**
     * Scans a validated block's Witness v2 P2MR spends at `height` and latches
     * `canary_triggered_height = height` if any untriggered canary commitment was solved.
     */
    void ObserveConfirmedWitnessSpends(
        int32_t height,
        const std::vector<std::vector<std::vector<uint8_t>>>& witness_stacks
    ) noexcept {
        if (height < 0) return;
        const uint8_t lat_lv = (leaf_profile == BITAGILE_LEAF_PROFILE_BIP441_COMPAT)
            ? BITAGILE_LEAF_LATTICE_BIP441_COMPAT
            : BITAGILE_LEAF_LATTICE_DEFAULT;
        const uint8_t hash_lv = (leaf_profile == BITAGILE_LEAF_PROFILE_BIP441_COMPAT)
            ? BITAGILE_LEAF_HASH_BIP441_COMPAT
            : BITAGILE_LEAF_HASH_DEFAULT;

        for (const auto& raw_items : witness_stacks) {
            size_t eff = raw_items.size();
            if (eff >= 2 && !raw_items.back().empty() && raw_items.back()[0] == 0x50) {
                eff -= 1;
            }
            if (eff < 3) continue;
            const auto& cb = raw_items[eff - 1];
            const auto& script = raw_items[eff - 2];
            if (cb.empty()) continue;
            const uint8_t lv = cb[0] & 0xfeU;

            if (lv == BITAGILE_LEAF_CLASSICAL && classical.has_canary &&
                classical.canary_triggered_height < 0 &&
                script.size() == 34 && script[0] == 0x20 && script[33] == 0xac) {
                if (std::memcmp(script.data() + 1, classical.canary_pk_commit.data(), 32) == 0) {
                    classical.canary_triggered_height = height;
                }
            } else if (lv == lat_lv && lattice.has_canary &&
                       lattice.canary_triggered_height < 0 &&
                       script.size() == 36 && script[0] == 0x01 && script[2] == 0x20 && script[35] == 0xba) {
                if (std::memcmp(script.data() + 3, lattice.canary_pk_commit.data(), 32) == 0) {
                    lattice.canary_triggered_height = height;
                }
            } else if (lv == hash_lv && hash.has_canary &&
                       hash.canary_triggered_height < 0 &&
                       script.size() == 36 && script[0] == 0x01 && script[2] == 0x20 && script[35] == 0xba) {
                if (std::memcmp(script.data() + 3, hash.canary_pk_commit.data(), 32) == 0) {
                    hash.canary_triggered_height = height;
                }
            }
        }
    }

    /** Validates a Signet block at `height` and updates any solved canary trigger on success. */
    ConsensusResult ConnectSignetBlockAtHeight(
        int32_t height,
        const std::vector<ConsensusTransaction>& block_txs,
        bool p2mr_active,
        bool bitagile_active
    ) {
        const BitAgilePolicyConfig policy = ResolvePolicyAtHeight(height);
        const ConsensusResult res = ConnectSignetBlock(block_txs, p2mr_active, bitagile_active, policy);
        if (res.ok && bitagile_active) {
            std::vector<std::vector<std::vector<uint8_t>>> stacks;
            for (const auto& tx : block_txs) {
                if (tx.is_coinbase) continue;
                for (const auto& in : tx.vin) {
                    if (IsWitnessV2P2mrScriptPubKey(in.prevout_script_pubkey)) {
                        stacks.push_back(in.witness.items);
                    }
                }
            }
            ObserveConfirmedWitnessSpends(height, stacks);
        }
        return res;
    }

    /** Unwinds any canary trigger latched at or above `disconnected_height` during chain reorgs. */
    void OnDisconnectBlock(int32_t disconnected_height) noexcept {
        if (classical.canary_triggered_height >= disconnected_height) {
            classical.canary_triggered_height = -1;
        }
        if (lattice.canary_triggered_height >= disconnected_height) {
            lattice.canary_triggered_height = -1;
        }
        if (hash.canary_triggered_height >= disconnected_height) {
            hash.canary_triggered_height = -1;
        }
    }

    /** Formats deterministic JSON telemetry for `getbitagileinfo` at `tip_height`. */
    std::string FormatGetBitAgileInfoJson(int32_t tip_height) const {
        const auto pol = ResolvePolicyAtHeight(tip_height);
        auto fmt_suite = [&](const char* name, const SuiteSchedule& sc, uint8_t st) {
            std::ostringstream s;
            s << "\"" << name << "\":{"
              << "\"state\":\"" << LifecycleStateName(st) << "\","
              << "\"s1_height\":" << sc.s1_height << ","
              << "\"s2_height\":" << sc.s2_height << ","
              << "\"has_canary\":" << (sc.has_canary ? "true" : "false") << ","
              << "\"canary_grace_blocks\":" << sc.canary_grace_blocks << ","
              << "\"canary_triggered_height\":" << sc.canary_triggered_height << ","
              << "\"effective_s2_height\":" << sc.EffectiveS2Height()
              << "}";
            return s.str();
        };

        std::ostringstream out;
        out << "{"
            << "\"height\":" << tip_height << ","
            << "\"abi_version\":" << bitagile_abi_version() << ","
            << "\"leaf_profile\":\""
            << (leaf_profile == BITAGILE_LEAF_PROFILE_BIP441_COMPAT ? "bip441compat" : "default") << "\","
            << "\"s1_vcu_surcharge\":" << s1_vcu_surcharge << ","
            << "\"max_block_vcu\":" << ((max_vcu_budget == 0) ? BITAGILE_MAX_BLOCK_VCU : max_vcu_budget) << ","
            << "\"suites\":{"
            << fmt_suite("classical", classical, pol.state_classical) << ","
            << fmt_suite("lattice", lattice, pol.state_lattice) << ","
            << fmt_suite("hash", hash, pol.state_hash)
            << "}}";
        return out.str();
    }
};

} // namespace bitagile

#endif /* BITAGILE_CONSENSUS_H */
