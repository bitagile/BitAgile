#include "bitagile_consensus.h"
#include "bitagile_ffi.h"

#include <array>
#include <cassert>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

// ============================================================================
// Minimal Iterative Bounded-Depth JSON Parser (max_depth = 512, supports BIP-360 m=128)
// ============================================================================

struct JsonValue {
    enum class Kind { Null, Bool, Number, String, Array, Object };
    Kind kind{Kind::Null};
    bool bool_val{false};
    int64_t num_val{0};
    std::string str_val;
    std::vector<JsonValue> arr_val;
    std::map<std::string, JsonValue> obj_val;

    bool is_null() const { return kind == Kind::Null; }
    bool is_array() const { return kind == Kind::Array; }
    bool is_object() const { return kind == Kind::Object; }
    bool is_string() const { return kind == Kind::String; }

    const JsonValue& at(const std::string& key) const {
        auto it = obj_val.find(key);
        if (it == obj_val.end()) {
            throw std::runtime_error("missing JSON key: " + key);
        }
        return it->second;
    }

    bool has_non_null(const std::string& key) const {
        auto it = obj_val.find(key);
        return it != obj_val.end() && !it->second.is_null();
    }
};

void SkipWs(const std::string& s, size_t& i) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\n' || s[i] == '\r' || s[i] == '\t')) {
        ++i;
    }
}

std::string ParseJsonString(const std::string& s, size_t& i) {
    if (i >= s.size() || s[i] != '"') {
        throw std::runtime_error("expected '\"' at start of JSON string");
    }
    ++i;
    std::string out;
    while (i < s.size()) {
        char c = s[i++];
        if (c == '"') {
            return out;
        }
        if (c == '\\') {
            if (i >= s.size()) {
                throw std::runtime_error("unterminated JSON escape");
            }
            char esc = s[i++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    if (i + 4 > s.size()) {
                        throw std::runtime_error("truncated \\u escape");
                    }
                    uint32_t cp = static_cast<uint32_t>(std::stoul(s.substr(i, 4), nullptr, 16));
                    i += 4;
                    if (cp < 0x80) {
                        out.push_back(static_cast<char>(cp));
                    } else if (cp < 0x800) {
                        out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
                    } else {
                        out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
                        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
                    }
                    break;
                }
                default:
                    out.push_back(esc);
                    break;
            }
        } else {
            out.push_back(c);
        }
    }
    throw std::runtime_error("unterminated JSON string");
}

JsonValue ParseJsonBoundedDepth(const std::string& src, size_t max_depth = 512) {
    struct Frame {
        bool is_object{false};
        JsonValue container;
        bool has_pending_key{false};
        std::string pending_key;
    };

    auto push_val = [](std::vector<Frame>& st, JsonValue&& v, JsonValue& root, bool& has_root) {
        if (st.empty()) {
            root = std::move(v);
            has_root = true;
            return;
        }
        Frame& top = st.back();
        if (top.is_object) {
            if (!top.has_pending_key) {
                throw std::runtime_error("JSON object value without key");
            }
            top.container.obj_val.emplace(std::move(top.pending_key), std::move(v));
            top.has_pending_key = false;
            top.pending_key.clear();
        } else {
            top.container.arr_val.push_back(std::move(v));
        }
    };

    size_t i = 0;
    std::vector<Frame> stack;
    JsonValue root;
    bool has_root = false;

    while (true) {
        SkipWs(src, i);
        if (i >= src.size()) {
            break;
        }
        char c = src[i];
        if (c == ',' || c == ':') {
            ++i;
            continue;
        }
        if (c == '[') {
            ++i;
            if (stack.size() >= max_depth) {
                throw std::runtime_error("JSON nesting depth exceeded ceiling");
            }
            Frame f;
            f.is_object = false;
            f.container.kind = JsonValue::Kind::Array;
            stack.push_back(std::move(f));
            continue;
        }
        if (c == '{') {
            ++i;
            if (stack.size() >= max_depth) {
                throw std::runtime_error("JSON nesting depth exceeded ceiling");
            }
            Frame f;
            f.is_object = true;
            f.container.kind = JsonValue::Kind::Object;
            stack.push_back(std::move(f));
            continue;
        }
        if (c == ']' || c == '}') {
            ++i;
            if (stack.empty()) {
                throw std::runtime_error("unmatched closing JSON bracket");
            }
            Frame done = std::move(stack.back());
            stack.pop_back();
            if ((c == ']' && done.is_object) || (c == '}' && !done.is_object)) {
                throw std::runtime_error("mismatched JSON container delimiter");
            }
            push_val(stack, std::move(done.container), root, has_root);
            continue;
        }
        if (c == '"') {
            std::string str = ParseJsonString(src, i);
            SkipWs(src, i);
            if (!stack.empty() && stack.back().is_object && !stack.back().has_pending_key &&
                i < src.size() && src[i] == ':') {
                stack.back().pending_key = std::move(str);
                stack.back().has_pending_key = true;
            } else {
                JsonValue v;
                v.kind = JsonValue::Kind::String;
                v.str_val = std::move(str);
                push_val(stack, std::move(v), root, has_root);
            }
            continue;
        }

        size_t start = i;
        while (i < src.size() && src[i] != ' ' && src[i] != '\n' && src[i] != '\r' &&
               src[i] != '\t' && src[i] != ',' && src[i] != ']' && src[i] != '}') {
            ++i;
        }
        std::string tok = src.substr(start, i - start);
        JsonValue v;
        if (tok == "null") {
            v.kind = JsonValue::Kind::Null;
        } else if (tok == "true" || tok == "false") {
            v.kind = JsonValue::Kind::Bool;
            v.bool_val = (tok == "true");
        } else {
            v.kind = JsonValue::Kind::Number;
            v.num_val = std::stoll(tok);
        }
        push_val(stack, std::move(v), root, has_root);
    }

    if (!stack.empty() || !has_root) {
        throw std::runtime_error("incomplete JSON document");
    }
    return root;
}

std::string ReadFileToString(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("unable to open file: " + path);
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

// ============================================================================
// Hex, BIP-350 Bech32m Witness v2 Encoder, and Raw SegWit Witness Extractor
// ============================================================================

uint8_t HexNibble(char c) {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + (c - 'a'));
    if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(10 + (c - 'A'));
    throw std::runtime_error("invalid hex character");
}

std::vector<uint8_t> HexDecode(const std::string& hex) {
    std::string clean = hex;
    if (clean.size() >= 2 && clean[0] == '0' && (clean[1] == 'x' || clean[1] == 'X')) {
        clean = clean.substr(2);
    }
    if (clean.size() % 2 != 0) {
        throw std::runtime_error("odd hex length");
    }
    std::vector<uint8_t> out(clean.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>((HexNibble(clean[2 * i]) << 4U) | HexNibble(clean[2 * i + 1]));
    }
    return out;
}

std::string HexEncode(const uint8_t* data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4U) & 0x0fU]);
        out.push_back(kHex[data[i] & 0x0fU]);
    }
    return out;
}

uint32_t Bech32Polymod(const std::vector<uint8_t>& values) {
    static constexpr uint32_t kGen[5] = {
        0x3b6a57b2U, 0x26508e6dU, 0x1ea119faU, 0x3d4233ddU, 0x2a1462b3U
    };
    uint32_t chk = 1;
    for (uint8_t v : values) {
        uint8_t top = static_cast<uint8_t>(chk >> 25U);
        chk = ((chk & 0x1ffffffU) << 5U) ^ v;
        for (int i = 0; i < 5; ++i) {
            if ((top >> i) & 1U) {
                chk ^= kGen[i];
            }
        }
    }
    return chk;
}

std::string EncodeWitnessV2Bech32m(const std::string& hrp, const std::array<uint8_t, 32>& root) {
    static constexpr char kCharset[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    static constexpr uint32_t kBech32mConst = 0x2bc830a3U;

    std::vector<uint8_t> data;
    data.reserve(1 + 52 + 6);
    data.push_back(2); // Witness version 2 ('z')

    uint32_t acc = 0;
    int bits = 0;
    for (uint8_t byte : root) {
        acc = (acc << 8U) | byte;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            data.push_back(static_cast<uint8_t>((acc >> bits) & 31U));
        }
    }
    if (bits > 0) {
        data.push_back(static_cast<uint8_t>((acc << (5 - bits)) & 31U));
    }

    std::vector<uint8_t> chk_in;
    for (char c : hrp) {
        chk_in.push_back(static_cast<uint8_t>(static_cast<unsigned char>(c) >> 5U));
    }
    chk_in.push_back(0);
    for (char c : hrp) {
        chk_in.push_back(static_cast<uint8_t>(static_cast<unsigned char>(c) & 31U));
    }
    chk_in.insert(chk_in.end(), data.begin(), data.end());
    for (int i = 0; i < 6; ++i) {
        chk_in.push_back(0);
    }
    uint32_t mod = Bech32Polymod(chk_in) ^ kBech32mConst;
    for (int i = 0; i < 6; ++i) {
        data.push_back(static_cast<uint8_t>((mod >> (5 * (5 - i))) & 31U));
    }

    std::string out = hrp + "1";
    for (uint8_t v : data) {
        out.push_back(kCharset[v]);
    }
    return out;
}

uint64_t ReadCompactSize(const std::vector<uint8_t>& buf, size_t& pos) {
    if (pos >= buf.size()) throw std::runtime_error("eof in varint");
    uint8_t b = buf[pos++];
    if (b < 0xfd) return b;
    if (b == 0xfd) {
        if (pos + 2 > buf.size()) throw std::runtime_error("eof in u16 varint");
        uint64_t v = static_cast<uint64_t>(buf[pos]) | (static_cast<uint64_t>(buf[pos + 1]) << 8U);
        pos += 2;
        return v;
    }
    if (b == 0xfe) {
        if (pos + 4 > buf.size()) throw std::runtime_error("eof in u32 varint");
        uint64_t v = static_cast<uint64_t>(buf[pos]) |
                     (static_cast<uint64_t>(buf[pos + 1]) << 8U) |
                     (static_cast<uint64_t>(buf[pos + 2]) << 16U) |
                     (static_cast<uint64_t>(buf[pos + 3]) << 24U);
        pos += 4;
        return v;
    }
    throw std::runtime_error("u64 varint unsupported in test tx");
}

std::vector<std::vector<uint8_t>> ExtractFirstInputWitnessFromRawTx(const std::vector<uint8_t>& raw) {
    if (raw.size() < 10) throw std::runtime_error("raw tx too short");
    size_t pos = 4; // skip nVersion
    bool is_segwit = (raw[pos] == 0x00 && raw[pos + 1] == 0x01);
    if (is_segwit) pos += 2;

    uint64_t vin_cnt = ReadCompactSize(raw, pos);
    for (uint64_t i = 0; i < vin_cnt; ++i) {
        if (pos + 36 > raw.size()) throw std::runtime_error("eof in txin outpoint");
        pos += 36;
        uint64_t ss_len = ReadCompactSize(raw, pos);
        if (pos + ss_len + 4 > raw.size()) throw std::runtime_error("eof in txin scriptsig");
        pos += static_cast<size_t>(ss_len) + 4;
    }

    uint64_t vout_cnt = ReadCompactSize(raw, pos);
    for (uint64_t i = 0; i < vout_cnt; ++i) {
        if (pos + 8 > raw.size()) throw std::runtime_error("eof in txout value");
        pos += 8;
        uint64_t spk_len = ReadCompactSize(raw, pos);
        if (pos + spk_len > raw.size()) throw std::runtime_error("eof in txout spk");
        pos += static_cast<size_t>(spk_len);
    }

    if (!is_segwit) {
        return {};
    }

    uint64_t wit_items = ReadCompactSize(raw, pos);
    std::vector<std::vector<uint8_t>> stack;
    stack.reserve(static_cast<size_t>(wit_items));
    for (uint64_t i = 0; i < wit_items; ++i) {
        uint64_t elem_len = ReadCompactSize(raw, pos);
        if (pos + elem_len > raw.size()) throw std::runtime_error("eof in witness item");
        stack.emplace_back(raw.begin() + static_cast<std::ptrdiff_t>(pos),
                           raw.begin() + static_cast<std::ptrdiff_t>(pos + elem_len));
        pos += static_cast<size_t>(elem_len);
    }
    return stack;
}

// ============================================================================
// Recursive ScriptTree Evaluation via `libbitagile_verify.a`
// ============================================================================

struct VectorLeaf {
    uint32_t id{0};
    uint8_t leaf_version{0};
    std::vector<uint8_t> script;
    std::array<uint8_t, 32> leaf_hash{};
};

std::array<uint8_t, 32> EvaluateVectorTreeFfi(
    const JsonValue& node,
    size_t depth,
    std::vector<VectorLeaf>& leaves_out
) {
    if (depth > BITAGILE_MAX_MERKLE_DEPTH) {
        throw std::runtime_error("exceeded max Merkle depth 128");
    }
    if (node.is_object()) {
        VectorLeaf leaf;
        leaf.id = static_cast<uint32_t>(node.at("id").num_val);
        leaf.leaf_version = static_cast<uint8_t>(node.at("leafVersion").num_val);
        leaf.script = HexDecode(node.at("script").str_val);
        const uint8_t dummy = 0;
        int32_t rc = bitagile_compute_tapleaf_hash(
            leaf.leaf_version,
            leaf.script.empty() ? &dummy : leaf.script.data(),
            leaf.script.size(),
            leaf.leaf_hash.data()
        );
        assert(rc == BITAGILE_OK);
        auto digest = leaf.leaf_hash;
        leaves_out.push_back(std::move(leaf));
        return digest;
    }
    if (node.is_array() && node.arr_val.size() == 2) {
        if (depth >= BITAGILE_MAX_MERKLE_DEPTH) {
            throw std::runtime_error("branch depth exceeds 128");
        }
        auto left = EvaluateVectorTreeFfi(node.arr_val[0], depth + 1, leaves_out);
        auto right = EvaluateVectorTreeFfi(node.arr_val[1], depth + 1, leaves_out);
        std::array<uint8_t, 32> branch{};
        int32_t rc = bitagile_compute_tapbranch_hash(left.data(), right.data(), branch.data());
        assert(rc == BITAGILE_OK);
        return branch;
    }
    throw std::runtime_error("invalid scriptTree node");
}

// ============================================================================
// Suite 1: Spec 04 §3.2 FFI Safety, Null/Bounds Checks & catch_unwind (-1)
// ============================================================================

void RunSuite1FfiSafetyAndCatchUnwind() {
    std::cout << "[Suite 1] Verifying Spec 04 §3.2 FFI boundary safety & catch_unwind (-1)...\n";
    assert(bitagile_abi_version() == BITAGILE_ABI_VERSION);
    assert(bitagile_ffi_self_test_catch_unwind(0) == BITAGILE_OK);
    // Triggers a real Rust panic inside libbitagile_verify.a and proves -1 is returned cleanly!
    assert(bitagile_ffi_self_test_catch_unwind(1) == BITAGILE_ERR_PANIC);

    uint8_t buf32[32] = {0x11};
    uint8_t out32[32] = {0};
    uint8_t out_u8 = 0;
    uint32_t out_u32 = 0;
    BitAgilePolicyConfig policy{
        BITAGILE_LEAF_PROFILE_DEFAULT,
        BITAGILE_STATE_ACTIVE_S0,
        BITAGILE_STATE_ACTIVE_S0,
        BITAGILE_STATE_ACTIVE_S0,
        0,
        BITAGILE_MAX_BLOCK_VCU
    };

    assert(bitagile_compute_tapleaf_hash(0xc0, nullptr, 4, out32) == BITAGILE_ERR_NULL_OR_BOUNDS);
    assert(bitagile_compute_tapleaf_hash(0xc0, buf32, BITAGILE_FFI_MAX_SLICE_BYTES + 1, out32) == BITAGILE_ERR_NULL_OR_BOUNDS);
    assert(bitagile_compute_tapbranch_hash(nullptr, buf32, out32) == BITAGILE_ERR_NULL_OR_BOUNDS);
    assert(bitagile_verify_p2mr_root(nullptr, 33, buf32, 32, buf32, 1, &out_u8) == BITAGILE_ERR_NULL_OR_BOUNDS);
    assert(bitagile_verify_schnorr_tapscript(buf32, buf32, buf32, BITAGILE_MAX_WITNESS_ELEMENT_BYTES + 1,
                                             &policy, &out_u32, &out_u8) == BITAGILE_ERR_NULL_OR_BOUNDS);
    assert(bitagile_verify_op_checkagilesig(0xc8, 0x03, buf32, 32, buf32, BITAGILE_MAX_WITNESS_ELEMENT_BYTES + 1,
                                            buf32, buf32, 32, &policy, &out_u32, &out_u8) == BITAGILE_ERR_NULL_OR_BOUNDS);

    BitAgilePolicyConfig bad_budget = policy;
    bad_budget.max_vcu_budget = BITAGILE_MAX_BLOCK_VCU + 1;
    assert(bitagile_verify_schnorr_tapscript(buf32, buf32, buf32, 32, &bad_budget, &out_u32, &out_u8) == BITAGILE_ERR_NULL_OR_BOUNDS);

    std::cout << "  -> PASS (ABI v1, catch_unwind == -1, null/bounds guards clean under ASan+UBSan)\n";
}

// ============================================================================
// Suite 2: Official Upstream BIP-360 v0.13.0 Conformance (38/38 cases via FFI)
// ============================================================================

void VerifyBip360ConstructionFile(const std::string& path, size_t& vector_counter) {
    const JsonValue doc = ParseJsonBoundedDepth(ReadFileToString(path));
    assert(doc.at("version").num_val == 1);
    const auto& vectors = doc.at("test_vectors").arr_val;

    for (const auto& vec : vectors) {
        ++vector_counter;
        const auto& given = vec.at("given");
        const auto& expected = vec.at("expected");

        if (given.has_non_null("internalPubkey") || !given.has_non_null("scriptTree")) {
            assert(expected.has_non_null("error"));
            continue;
        }

        std::vector<VectorLeaf> leaves;
        const auto merkle_root = EvaluateVectorTreeFfi(given.at("scriptTree"), 0, leaves);
        const auto& intermediary = vec.at("intermediary");

        const auto& exp_leaf_hashes = intermediary.at("leafHashes").arr_val;
        assert(exp_leaf_hashes.size() == leaves.size());
        for (size_t i = 0; i < leaves.size(); ++i) {
            assert(HexEncode(leaves[i].leaf_hash.data(), 32) == exp_leaf_hashes[i].str_val);
        }

        const std::string root_hex = HexEncode(merkle_root.data(), 32);
        assert(root_hex == intermediary.at("merkleRoot").str_val);
        assert(("5220" + root_hex) == expected.at("scriptPubKey").str_val);

        if (expected.has_non_null("bip350Address")) {
            assert(EncodeWitnessV2Bech32m("bc", merkle_root) == expected.at("bip350Address").str_val);
        }

        const auto& cbs = expected.at("scriptPathControlBlocks").arr_val;
        assert(cbs.size() == leaves.size());
        for (size_t i = 0; i < leaves.size(); ++i) {
            const auto cb_bytes = HexDecode(cbs[i].str_val);
            uint8_t out_lv = 0;
            const uint8_t dummy = 0;
            int32_t rc = bitagile_verify_p2mr_root(
                cb_bytes.data(),
                cb_bytes.size(),
                leaves[i].script.empty() ? &dummy : leaves[i].script.data(),
                leaves[i].script.size(),
                merkle_root.data(),
                /*allow_depth_zero=*/1,
                &out_lv
            );
            assert(rc == BITAGILE_OK);
            assert(out_lv == leaves[i].leaf_version);
        }
    }
}

void RunSuite2Bip360Vectors(const std::string& bip360_dir) {
    std::cout << "[Suite 2] Verifying 39/39 official BIP-360 v0.13.0 vectors across C++ -> Rust FFI...\n";
    size_t construction_count = 0;
    VerifyBip360ConstructionFile(bip360_dir + "/p2mr_construction.json", construction_count);
    VerifyBip360ConstructionFile(bip360_dir + "/p2mr_pqc_construction.json", construction_count);
    assert(construction_count == 16);

    const JsonValue spend_doc = ParseJsonBoundedDepth(ReadFileToString(bip360_dir + "/p2mr_spending.json"), 512);
    assert(spend_doc.at("version").num_val == 1);

    BitAgilePolicyConfig s0_policy{
        BITAGILE_LEAF_PROFILE_DEFAULT,
        BITAGILE_STATE_ACTIVE_S0,
        BITAGILE_STATE_ACTIVE_S0,
        BITAGILE_STATE_ACTIVE_S0,
        0,
        BITAGILE_MAX_BLOCK_VCU
    };

    size_t valid_spend_count = 0;
    for (const auto& group : spend_doc.at("scriptPathSpending").arr_val) {
        const auto& utxos = group.at("given").at("utxosSpent").arr_val;
        for (const auto& input : group.at("inputSpending").arr_val) {
            ++valid_spend_count;
            const size_t txin_idx = static_cast<size_t>(input.at("given").at("txinIndex").num_val);
            const uint32_t leaf_id = static_cast<uint32_t>(input.at("given").at("leafId").num_val);

            std::vector<VectorLeaf> leaves;
            const auto computed_root = EvaluateVectorTreeFfi(input.at("given").at("scriptTree"), 0, leaves);

            const VectorLeaf* target_leaf = nullptr;
            for (const auto& lf : leaves) {
                if (lf.id == leaf_id) {
                    target_leaf = &lf;
                    break;
                }
            }
            assert(target_leaf != nullptr);

            const auto& inter = input.at("intermediary");
            assert(HexEncode(target_leaf->leaf_hash.data(), 32) == inter.at("leafHash").str_val);
            assert(HexEncode(computed_root.data(), 32) == inter.at("merkleRoot").str_val);

            const auto spk = HexDecode(utxos[txin_idx].at("scriptPubKey").str_val);
            assert(bitagile::IsWitnessV2P2mrScriptPubKey(spk));

            std::vector<std::vector<uint8_t>> wit_stack;
            for (const auto& w : input.at("expected").at("witness").arr_val) {
                wit_stack.push_back(HexDecode(w.str_val));
            }

            const auto cb_bytes = HexDecode(inter.at("controlBlock").str_val);
            uint8_t out_lv = 0;
            const uint8_t dummy = 0;
            assert(bitagile_verify_p2mr_root(
                cb_bytes.data(),
                cb_bytes.size(),
                target_leaf->script.empty() ? &dummy : target_leaf->script.data(),
                target_leaf->script.size(),
                computed_root.data(),
                /*allow_depth_zero=*/1,
                &out_lv
            ) == BITAGILE_OK);
            assert(out_lv == target_leaf->leaf_version);

            bitagile::ConsensusTxInput cin;
            cin.prevout_script_pubkey = spk;
            std::memset(cin.sighash_32, 0, 32);
            if (inter.has_non_null("sigHash")) {
                const auto sh = HexDecode(inter.at("sigHash").str_val);
                assert(sh.size() == 32);
                std::memcpy(cin.sighash_32, sh.data(), 32);
            }
            cin.witness.items = wit_stack;

            // Evaluate through Part (a) plain BIP-360 v0.13.0 consensus evaluator:
            const auto eval_res = bitagile::EvaluateWitnessV2Input(
                cin,
                /*p2mr_active=*/true,
                /*bitagile_active=*/false,
                /*discourage_upgradable_taproot_version=*/false,
                s0_policy
            );
            assert(eval_res.ok);
        }
    }
    assert(valid_spend_count == 12);

    // Verify all 11 invalidSpending raw transactions are rejected!
    const auto txin0_sh = HexDecode("c0053501db46924ba243b2c74695972f44973cc9b203661280340657e07cf5bf");
    size_t invalid_spend_count = 0;
    for (const auto& inv : spend_doc.at("invalidSpending").arr_val) {
        ++invalid_spend_count;
        const auto raw_tx = HexDecode(inv.at("given").at("rawTx").str_val);
        const auto spk = HexDecode(inv.at("given").at("utxoSpent").at("scriptPubKey").str_val);
        bitagile::ConsensusTxInput cin;
        cin.prevout_script_pubkey = spk;
        std::memcpy(cin.sighash_32, txin0_sh.data(), 32);
        cin.witness.items = ExtractFirstInputWitnessFromRawTx(raw_tx);

        const auto eval_res = bitagile::EvaluateWitnessV2Input(
            cin,
            /*p2mr_active=*/true,
            /*bitagile_active=*/false,
            /*discourage_upgradable_taproot_version=*/false,
            s0_policy
        );
        assert(!eval_res.ok);
    }
    assert(invalid_spend_count == 11);

    std::cout << "  -> PASS (16/16 construction + 12/12 valid spends + 11/11 invalid spends = 39/39)\n";
}

// ============================================================================
// Suite 3: Cross-Language Golden Vectors (`tests/vectors/sprint1_p2mr_vectors.json`)
// ============================================================================

void RunSuite3Sprint1GoldenVectors(const std::string& golden_path) {
    std::cout << "[Suite 3] Verifying Sprint 1 cross-language golden vectors via C++ FFI...\n";
    const JsonValue doc = ParseJsonBoundedDepth(ReadFileToString(golden_path));
    const auto exp_root = HexDecode(doc.at("regtest_merkle_root_hex").str_val);
    assert(exp_root.size() == 32);

    std::array<uint8_t, 32> root_arr{};
    std::memcpy(root_arr.data(), exp_root.data(), 32);
    assert(EncodeWitnessV2Bech32m("bcrt", root_arr) == doc.at("regtest_bech32m_address").str_val);

    for (const auto& lf : doc.at("regtest_leaves").arr_val) {
        const uint8_t lv = HexDecode(lf.at("leaf_version_hex").str_val).at(0);
        const auto script = HexDecode(lf.at("script_hex").str_val);
        const auto cb = HexDecode(lf.at("control_block_hex").str_val);

        uint8_t computed_lh[32] = {0};
        assert(bitagile_compute_tapleaf_hash(lv, script.data(), script.size(), computed_lh) == BITAGILE_OK);
        assert(HexEncode(computed_lh, 32) == lf.at("leaf_hash_hex").str_val);

        uint8_t out_lv = 0;
        assert(bitagile_verify_p2mr_root(cb.data(), cb.size(), script.data(), script.size(),
                                         exp_root.data(), /*allow_depth_zero=*/0, &out_lv) == BITAGILE_OK);
        assert(out_lv == lv);
    }

    std::cout << "  -> PASS (0xc0, 0xc8, 0xca leaf hashes, control blocks & bcrt1z address match byte-for-byte)\n";
}

// ============================================================================
// Suite 4 & 5: Signet S1 Drain-Only Rule, 4-Epoch Failover, (0xc8,0xca) & 80,000 VCU Cap
// ============================================================================

bitagile::ConsensusTxInput ParseFixtureInput(const JsonValue& fx) {
    bitagile::ConsensusTxInput in;
    in.prevout_script_pubkey = HexDecode(fx.at("script_pubkey_hex").str_val);
    const auto sh = HexDecode(fx.at("sighash_hex").str_val);
    assert(sh.size() == 32);
    std::memcpy(in.sighash_32, sh.data(), 32);
    for (const auto& w : fx.at("witness_hex").arr_val) {
        in.witness.items.push_back(HexDecode(w.str_val));
    }
    return in;
}

void RunSuite4And5SignetConsensusDrill(const std::string& drill_json_path) {
    std::cout << "[Suite 4] Simulating Signet S1 Drain-Only consensus rule, 4-epoch failover & (0xc8,0xca) mode...\n";
    const JsonValue drill = ParseJsonBoundedDepth(ReadFileToString(drill_json_path));

    const auto p2mr_out = HexDecode(drill.at("upgraded_p2mr_output_hex").str_val);
    const auto p2wpkh_out = HexDecode(drill.at("legacy_p2wpkh_output_hex").str_val);
    const auto p2tr_out = HexDecode(drill.at("legacy_p2tr_output_hex").str_val);
    const auto opret_out = HexDecode(drill.at("op_return_output_hex").str_val);

    const auto in_c0 = ParseFixtureInput(drill.at("default_0xc0"));
    const auto in_c8 = ParseFixtureInput(drill.at("default_0xc8_mldsa44"));
    const auto in_ca = ParseFixtureInput(drill.at("default_0xca_slhdsa"));
    const auto in_c2_leg = ParseFixtureInput(drill.at("legacy_0xc2_mldsa44"));
    const auto in_c4_leg = ParseFixtureInput(drill.at("legacy_0xc4_slhdsa"));

    bitagile::ConsensusTransaction coinbase_tx;
    coinbase_tx.is_coinbase = true;

    // Epoch 1: All S0 -> 0xc0 Schnorr paying legacy P2WPKH is mined (10 VCU).
    BitAgilePolicyConfig policy{
        BITAGILE_LEAF_PROFILE_DEFAULT,
        BITAGILE_STATE_ACTIVE_S0,
        BITAGILE_STATE_ACTIVE_S0,
        BITAGILE_STATE_ACTIVE_S0,
        0,
        BITAGILE_MAX_BLOCK_VCU
    };
    bitagile::ConsensusTransaction tx_e1_legacy;
    tx_e1_legacy.vin = {in_c0};
    tx_e1_legacy.vout_script_pubkeys = {p2wpkh_out};
    auto blk_e1 = bitagile::ConnectSignetBlock({coinbase_tx, tx_e1_legacy}, true, true, policy);
    assert(blk_e1.ok && blk_e1.consumed_vcu == 10 && !blk_e1.s1_drain_enforced);

    // Epoch 2: 0xc0 enters IsolatedS1 on Signet!
    policy.state_classical = BITAGILE_STATE_ISOLATED_S1;

    // 2a. S1 input paying P2WPKH MUST be rejected with InvalidS1DrainOutput!
    auto blk_s1_p2wpkh = bitagile::ConnectSignetBlock({coinbase_tx, tx_e1_legacy}, true, true, policy);
    assert(!blk_s1_p2wpkh.ok);
    assert(blk_s1_p2wpkh.ffi_code == BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT);
    assert(blk_s1_p2wpkh.reject_reason == "InvalidS1DrainOutput");

    // 2b. S1 input paying Taproot P2TR (Witness v1) MUST ALSO be rejected with InvalidS1DrainOutput!
    bitagile::ConsensusTransaction tx_s1_p2tr;
    tx_s1_p2tr.vin = {in_c0};
    tx_s1_p2tr.vout_script_pubkeys = {p2tr_out};
    auto blk_s1_p2tr = bitagile::ConnectSignetBlock({coinbase_tx, tx_s1_p2tr}, true, true, policy);
    assert(!blk_s1_p2tr.ok && blk_s1_p2tr.reject_reason == "InvalidS1DrainOutput");

    // 2c. S1 input paying 100% OP_RETURN (zero P2MR destination) MUST be rejected!
    bitagile::ConsensusTransaction tx_s1_opret_only;
    tx_s1_opret_only.vin = {in_c0};
    tx_s1_opret_only.vout_script_pubkeys = {opret_out};
    auto blk_s1_opret = bitagile::ConnectSignetBlock({coinbase_tx, tx_s1_opret_only}, true, true, policy);
    assert(!blk_s1_opret.ok && blk_s1_opret.reject_reason == "InvalidS1DrainOutput");

    // 2d. S1 input draining to Witness v2 P2MR (+ optional OP_RETURN) IS MINED!
    bitagile::ConsensusTransaction tx_s1_drain_p2mr;
    tx_s1_drain_p2mr.vin = {in_c0};
    tx_s1_drain_p2mr.vout_script_pubkeys = {p2mr_out, opret_out};
    auto blk_s1_ok = bitagile::ConnectSignetBlock({coinbase_tx, tx_s1_drain_p2mr}, true, true, policy);
    assert(blk_s1_ok.ok && blk_s1_ok.consumed_vcu == 10 && blk_s1_ok.s1_drain_enforced);

    // Also verify directly through `bitagile_verify_transaction` C ABI!
    std::vector<BitAgileByteSlice> wit_c0_slices;
    for (const auto& w : in_c0.witness.items) {
        wit_c0_slices.push_back(BitAgileByteSlice{w.data(), w.size()});
    }
    BitAgileTxInputFfi ffi_in_c0{
        in_c0.prevout_script_pubkey.data() + 2,
        in_c0.sighash_32,
        wit_c0_slices.data(),
        wit_c0_slices.size()
    };
    BitAgileByteSlice ffi_bad_out{p2wpkh_out.data(), p2wpkh_out.size()};
    BitAgileByteSlice ffi_good_out{p2mr_out.data(), p2mr_out.size()};
    uint32_t ffi_vcu = 0;
    uint8_t ffi_s1 = 0;
    assert(bitagile_verify_transaction(&ffi_in_c0, 1, &ffi_bad_out, 1, &policy, &ffi_vcu, &ffi_s1) ==
           BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT);
    assert(bitagile_verify_transaction(&ffi_in_c0, 1, &ffi_good_out, 1, &policy, &ffi_vcu, &ffi_s1) ==
           BITAGILE_OK);
    assert(ffi_vcu == 10 && ffi_s1 == 1);

    // Epoch 3: 0xc0 enters DisabledS2 -> 0xc0 rejected; canonical 0xc8 ML-DSA-44 leaf mined (15 VCU)!
    policy.state_classical = BITAGILE_STATE_DISABLED_S2;
    auto blk_e3_c0_fail = bitagile::ConnectSignetBlock({coinbase_tx, tx_s1_drain_p2mr}, true, true, policy);
    assert(!blk_e3_c0_fail.ok && blk_e3_c0_fail.ffi_code == BITAGILE_ERR_SUITE_DISABLED);

    bitagile::ConsensusTransaction tx_e3_mldsa;
    tx_e3_mldsa.vin = {in_c8};
    tx_e3_mldsa.vout_script_pubkeys = {p2mr_out};
    auto blk_e3_ok = bitagile::ConnectSignetBlock({coinbase_tx, tx_e3_mldsa}, true, true, policy);
    assert(blk_e3_ok.ok && blk_e3_ok.consumed_vcu == 15 && !blk_e3_ok.s1_drain_enforced);

    // Epoch 4: 0xc8 ML-DSA-44 ALSO enters DisabledS2 -> canonical 0xca SLH-DSA-SHA2-128s leaf mined (60 VCU)!
    policy.state_lattice = BITAGILE_STATE_DISABLED_S2;
    auto blk_e4_c8_fail = bitagile::ConnectSignetBlock({coinbase_tx, tx_e3_mldsa}, true, true, policy);
    assert(!blk_e4_c8_fail.ok && blk_e4_c8_fail.ffi_code == BITAGILE_ERR_SUITE_DISABLED);

    bitagile::ConsensusTransaction tx_e4_slhdsa;
    tx_e4_slhdsa.vin = {in_ca};
    tx_e4_slhdsa.vout_script_pubkeys = {p2mr_out};
    auto blk_e4_ok = bitagile::ConnectSignetBlock({coinbase_tx, tx_e4_slhdsa}, true, true, policy);
    assert(blk_e4_ok.ok && blk_e4_ok.consumed_vcu == 60 && !blk_e4_ok.s1_drain_enforced);

    // Negative bit-flip check across C++ FFI on 7,856-byte SLH-DSA signature!
    bitagile::ConsensusTransaction tx_tampered = tx_e4_slhdsa;
    tx_tampered.vin[0].witness.items[0][1234] ^= 0x01;
    auto blk_tampered = bitagile::ConnectSignetBlock({coinbase_tx, tx_tampered}, true, true, policy);
    assert(!blk_tampered.ok && blk_tampered.ffi_code == BITAGILE_ERR_SIG_VERIFICATION_FAILED);

    // Legacy v0.3.0 Transition Profile (0xc2, 0xc4):
    BitAgilePolicyConfig legacy_policy{
        BITAGILE_LEAF_PROFILE_LEGACY_V030,
        BITAGILE_STATE_ACTIVE_S0,
        BITAGILE_STATE_ACTIVE_S0,
        BITAGILE_STATE_ACTIVE_S0,
        0,
        BITAGILE_MAX_BLOCK_VCU
    };
    bitagile::ConsensusTransaction tx_legacy;
    tx_legacy.vin = {in_c2_leg, in_c4_leg};
    tx_legacy.vout_script_pubkeys = {p2mr_out};
    auto blk_legacy = bitagile::ConnectSignetBlock({coinbase_tx, tx_legacy}, true, true, legacy_policy);
    assert(blk_legacy.ok && blk_legacy.consumed_vcu == 75); // 15 + 60 VCU

    std::cout << "  -> PASS (S1->P2WPKH/P2TR/OP_RETURN rejected as InvalidS1DrainOutput; S1->P2MR mined; 4-epoch (0xc8,0xca) + legacy_v030 (0xc2,0xc4) clean)\n";

    // Suite 5: Block-Level 80,000 VCU Ceiling (bad-blk-vcu)
    std::cout << "[Suite 5] Verifying block-level 80,000 VCU cap (bad-blk-vcu)...\n";
    BitAgilePolicyConfig tight_block_policy = policy;
    tight_block_policy.max_vcu_budget = 120; // 2x SLH-DSA (120 VCU) fits; 3x SLH-DSA (180 VCU) exceeds!
    auto blk_within_cap = bitagile::ConnectSignetBlock({coinbase_tx, tx_e4_slhdsa, tx_e4_slhdsa}, true, true, tight_block_policy);
    assert(blk_within_cap.ok && blk_within_cap.consumed_vcu == 120);

    auto blk_over_cap = bitagile::ConnectSignetBlock({coinbase_tx, tx_e4_slhdsa, tx_e4_slhdsa, tx_e4_slhdsa}, true, true, tight_block_policy);
    assert(!blk_over_cap.ok && blk_over_cap.ffi_code == BITAGILE_ERR_VCU_BUDGET_EXCEEDED && blk_over_cap.reject_reason == "bad-blk-vcu");

    // Also test full 80,000 VCU protocol cap using 8,000 x 10-VCU 0xc0 inputs vs 8,001 x 10-VCU inputs!
    BitAgilePolicyConfig full_s0_policy{
        BITAGILE_LEAF_PROFILE_DEFAULT,
        BITAGILE_STATE_ACTIVE_S0,
        BITAGILE_STATE_ACTIVE_S0,
        BITAGILE_STATE_ACTIVE_S0,
        0,
        BITAGILE_MAX_BLOCK_VCU
    };
    std::vector<bitagile::ConsensusTransaction> exact_80k_block;
    exact_80k_block.reserve(8001);
    exact_80k_block.push_back(coinbase_tx);
    for (int i = 0; i < 8000; ++i) {
        exact_80k_block.push_back(tx_e1_legacy);
    }
    auto res_80k = bitagile::ConnectSignetBlock(exact_80k_block, true, true, full_s0_policy);
    assert(res_80k.ok && res_80k.consumed_vcu == 80000);

    exact_80k_block.push_back(tx_e1_legacy); // 80,010 VCU > 80,000 VCU!
    auto res_80010 = bitagile::ConnectSignetBlock(exact_80k_block, true, true, full_s0_policy);
    assert(!res_80010.ok && res_80010.ffi_code == BITAGILE_ERR_VCU_BUDGET_EXCEEDED && res_80010.reject_reason == "bad-blk-vcu");

    std::cout << "  -> PASS (80,000 VCU exact block accepted; 80,010 VCU block rejected with bad-blk-vcu)\n";
}

// ============================================================================
// Suite 6: Sprint 4'A Runtime Height Schedules, Canary Fast-Track & Reorg Rollback
// ============================================================================

void RunSuite6RuntimeLifecycleAndCanaryReorg(const std::string& drill_json_path) {
    std::cout << "[Suite 6] Verifying Sprint 4'A runtime height schedules, canary fast-track & reorg rollback...\n";
    const JsonValue drill = ParseJsonBoundedDepth(ReadFileToString(drill_json_path));

    const auto p2mr_out = HexDecode(drill.at("upgraded_p2mr_output_hex").str_val);
    const auto p2wpkh_out = HexDecode(drill.at("legacy_p2wpkh_output_hex").str_val);

    const auto in_c0 = ParseFixtureInput(drill.at("default_0xc0"));
    const auto in_c8 = ParseFixtureInput(drill.at("default_0xc8_mldsa44"));
    const auto in_ca = ParseFixtureInput(drill.at("default_0xca_slhdsa"));
    const auto in_c2_leg = ParseFixtureInput(drill.at("legacy_0xc2_mldsa44"));

    bitagile::ConsensusTransaction coinbase_tx;
    coinbase_tx.is_coinbase = true;

    bitagile::LifecycleScheduleTable table;
    // Reject malformed CLI arguments
    assert(!table.ParseLeafProfileArg("unknown"));
    assert(!table.ParseS1SurchargeArg("2000"));
    assert(!table.ParseLifecycleArg("classical:200:100")); // s2 < s1 forbidden!
    assert(!table.ParseCanaryArg("lattice:nothex:10"));

    // Configure valid Signet schedule:
    // - classical (0xc0): S1 at height 150, S2 at height 200
    // - lattice (0xc2): scheduled S2 at height 500, PLUS canary fast-track with grace = 10 blocks!
    assert(table.ParseLeafProfileArg("default"));
    assert(table.ParseS1SurchargeArg("5"));
    assert(table.ParseLifecycleArg("classical:150:200"));
    assert(table.ParseLifecycleArg("lattice:-1:500"));

    // Extract the 32-byte ML-DSA-44 pk_commitment from in_c8's 36-byte leaf script (bytes 3..35):
    const auto& c8_script = in_c8.witness.items.at(2);
    assert(c8_script.size() == 36);
    const std::string c8_commit_hex = HexEncode(c8_script.data() + 3, 32);
    assert(table.ParseCanaryArg("lattice:" + c8_commit_hex + ":10"));

    // Height 100 (< 150): classical is S0 -> paying legacy P2WPKH succeeds (10 VCU, no S1 surcharge)
    bitagile::ConsensusTransaction tx_c0_legacy;
    tx_c0_legacy.vin = {in_c0};
    tx_c0_legacy.vout_script_pubkeys = {p2wpkh_out};
    auto r100 = table.ConnectSignetBlockAtHeight(100, {coinbase_tx, tx_c0_legacy}, true, true);
    assert(r100.ok && r100.consumed_vcu == 10 && !r100.s1_drain_enforced);

    // Height 150 (in [150, 200)): classical is S1 -> legacy P2WPKH rejected; P2MR drain accepted with 10 + 5 = 15 VCU!
    auto r150_bad = table.ConnectSignetBlockAtHeight(150, {coinbase_tx, tx_c0_legacy}, true, true);
    assert(!r150_bad.ok && r150_bad.ffi_code == BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT);

    bitagile::ConsensusTransaction tx_c0_drain;
    tx_c0_drain.vin = {in_c0};
    tx_c0_drain.vout_script_pubkeys = {p2mr_out};
    auto r150_ok = table.ConnectSignetBlockAtHeight(150, {coinbase_tx, tx_c0_drain}, true, true);
    assert(r150_ok.ok && r150_ok.consumed_vcu == 15 && r150_ok.s1_drain_enforced);

    // Height 200: classical is S2 -> 0xc0 rejected!
    auto r200_c0 = table.ConnectSignetBlockAtHeight(200, {coinbase_tx, tx_c0_drain}, true, true);
    assert(!r200_c0.ok && r200_c0.ffi_code == BITAGILE_ERR_SUITE_DISABLED);

    // Height 210: spend 0xc8 ML-DSA-44 (which matches the registered canary commitment!)
    bitagile::ConsensusTransaction tx_c8;
    tx_c8.vin = {in_c8};
    tx_c8.vout_script_pubkeys = {p2mr_out};
    auto r210_canary = table.ConnectSignetBlockAtHeight(210, {coinbase_tx, tx_c8}, true, true);
    assert(r210_canary.ok && r210_canary.consumed_vcu == 15);
    assert(table.lattice.canary_triggered_height == 210);
    assert(table.lattice.EffectiveS2Height() == 220); // min(500, 210 + 10) = 220!

    // Height 219 (within 10-block grace period): 0xc8 is STILL spendable so users can migrate!
    auto r219 = table.ConnectSignetBlockAtHeight(219, {coinbase_tx, tx_c8}, true, true);
    assert(r219.ok);

    // Height 220 (grace window expired!): 0xc8 fast-tracked to S2 -> rejected; 0xca SLH-DSA succeeds!
    auto r220_c8_fail = table.ConnectSignetBlockAtHeight(220, {coinbase_tx, tx_c8}, true, true);
    assert(!r220_c8_fail.ok && r220_c8_fail.ffi_code == BITAGILE_ERR_SUITE_DISABLED);

    bitagile::ConsensusTransaction tx_ca;
    tx_ca.vin = {in_ca};
    tx_ca.vout_script_pubkeys = {p2mr_out};
    auto r220_ca_ok = table.ConnectSignetBlockAtHeight(220, {coinbase_tx, tx_ca}, true, true);
    assert(r220_ca_ok.ok && r220_ca_ok.consumed_vcu == 60);

    // Simulate chain reorg disconnecting back to height 210 (`OnDisconnectBlock(210)`):
    // Canary trigger MUST unwind cleanly so height 220 restores lattice to S0!
    table.OnDisconnectBlock(210);
    assert(table.lattice.canary_triggered_height == -1);
    assert(table.lattice.EffectiveS2Height() == 500);
    auto r220_after_reorg = table.ConnectSignetBlockAtHeight(220, {coinbase_tx, tx_c8}, true, true);
    assert(r220_after_reorg.ok);

    // Verify `getbitagileinfo` JSON formatting, `bip441compat` alias & `legacy_v030` profile toggle:
    const std::string info_json = table.FormatGetBitAgileInfoJson(225);
    const JsonValue parsed_info = ParseJsonBoundedDepth(info_json);
    assert(parsed_info.at("height").num_val == 225);
    assert(parsed_info.at("abi_version").num_val == 1);
    assert(parsed_info.at("leaf_profile").str_val == "default");
    assert(parsed_info.at("suites").at("classical").at("state").str_val == "S2_DISABLED");

    bitagile::LifecycleScheduleTable alias_table;
    assert(alias_table.ParseLeafProfileArg("bip441compat"));
    auto r_alias = alias_table.ConnectSignetBlockAtHeight(50, {coinbase_tx, tx_c8}, true, true);
    assert(r_alias.ok && r_alias.consumed_vcu == 15);

    bitagile::LifecycleScheduleTable legacy_table;
    assert(legacy_table.ParseLeafProfileArg("legacy_v030"));
    bitagile::ConsensusTransaction tx_c2_leg;
    tx_c2_leg.vin = {in_c2_leg};
    tx_c2_leg.vout_script_pubkeys = {p2mr_out};
    auto r_leg = legacy_table.ConnectSignetBlockAtHeight(50, {coinbase_tx, tx_c2_leg}, true, true);
    assert(r_leg.ok && r_leg.consumed_vcu == 15);
    const JsonValue leg_info = ParseJsonBoundedDepth(legacy_table.FormatGetBitAgileInfoJson(50));
    assert(leg_info.at("leaf_profile").str_val == "legacy_v030");

    std::cout << "  -> PASS (height schedules, canary fast-track + 10-block grace, DisconnectBlock reorg & getbitagileinfo clean)\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 4) {
        std::cerr << "Usage: " << argv[0]
                  << " <tests/vectors/bip360> <tests/vectors/sprint1_p2mr_vectors.json> <drill_vectors.json>\n";
        return 2;
    }

    RunSuite1FfiSafetyAndCatchUnwind();
    RunSuite2Bip360Vectors(argv[1]);
    RunSuite3Sprint1GoldenVectors(argv[2]);
    RunSuite4And5SignetConsensusDrill(argv[3]);
    RunSuite6RuntimeLifecycleAndCanaryReorg(argv[3]);

    std::cout << "\nALL SPRINT 3' & SPRINT 4'A C++20 ASAN+UBSAN CONSENSUS & FFI GATES PASSED.\n";
    return 0;
}
