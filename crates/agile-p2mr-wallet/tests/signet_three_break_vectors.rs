#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

//! Cross-implementation conformance test suite for `tests/vectors/signet_three_break_repro.json` (`s4d`).
//!
//! Verifies all 4 epochs of the three-break Signet failover rehearsal across both
//! canonical v0.3.1 `default` `(0xc0, 0xc8, 0xca)` and transition `legacy_v030` `(0xc0, 0xc2, 0xc4)` leaf profiles
//! using public verification artifacts only (zero mnemonics, zero master seeds, zero private keys).

use std::fs;
use std::path::PathBuf;

use agile_p2mr_wallet::{
    decode_p2mr_address, encode_p2mr_address, encode_p2mr_script_pubkey, tapbranch_hash,
    tapleaf_hash, verify_agile_transaction, verify_p2mr_spend, AgileNetwork, AgileTxInput,
    AgileWalletError, CompactControlBlock, OutputScriptKind, SuiteHealthPolicy, TxOutputScript,
    LEAF_VERSION_CLASSICAL, LEAF_VERSION_HASH, LEAF_VERSION_LATTICE, LEAF_VERSION_RESERVED_STARK,
    MAX_BLOCK_VCU, MAX_WITNESS_ELEMENT_BYTES, OP_CHECKAGILESIG, OP_PUSHBYTES_1, OP_PUSHBYTES_32,
};
use agile_primitives::{
    AgileCryptoSuite, MlDsa44Suite, SchnorrSecp256k1Suite, SlhDsaSha2_128sSuite,
    SuiteLifecycleState,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const LEAF_LATTICE_LEGACY_V030: u8 = 0xc2;
const LEAF_HASH_LEGACY_V030: u8 = 0xc4;

#[derive(Debug, Deserialize)]
struct VectorBundle {
    schema_version: u32,
    provenance: Provenance,
    profiles: Vec<ProfileVectorSet>,
}

#[derive(Debug, Deserialize)]
struct Provenance {
    spec_version: String,
    git_commit: String,
    libbitagile_verify_sha256: String,
    max_block_weight_wu: usize,
    max_block_vcu: u32,
}

#[derive(Debug, Deserialize)]
struct ProfileVectorSet {
    leaf_profile: String,
    network: String,
    signet_bech32m_address: String,
    script_pubkey_hex: String,
    merkle_root_hex: String,
    tapbranch_depth2_hex: String,
    leaves: Vec<LeafDescriptor>,
    epochs: Vec<EpochCaseVector>,
}

#[derive(Debug, Deserialize)]
struct LeafDescriptor {
    leaf_version_hex: String,
    alg_tag_hex: String,
    depth: usize,
    pk_commitment_hex: String,
    leaf_script_hex: String,
    tapleaf_hash_hex: String,
    control_block_hex: String,
}

#[derive(Debug, Deserialize)]
struct PolicyStateJson {
    classical: String,
    lattice: String,
    hash: String,
}

#[derive(Debug, Deserialize)]
struct UtxoSpentJson {
    prev_txid_hex: String,
    vout: u32,
    amount_sats: u64,
}

#[derive(Debug, Deserialize)]
struct EpochCaseVector {
    case_id: String,
    epoch: u32,
    description: String,
    simulated_block_height: u32,
    policy_state: PolicyStateJson,
    utxo_spent: UtxoSpentJson,
    tx_hex: String,
    txid: String,
    wtxid: String,
    sighash_hex: String,
    outputs_script_pubkey_hex: Vec<String>,
    witness_stack_hex: Vec<String>,
    repeat_input_count: usize,
    expected_valid: bool,
    expected_reject_reason: Option<String>,
    expected_vcu: u32,
    expected_s1_drain_enforced: bool,
    tx_weight_wu: usize,
    tx_vbytes: usize,
}

fn load_vector_file() -> (String, VectorBundle) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/vectors/signet_three_break_repro.json");
    let raw = fs::read_to_string(&path).expect("read tests/vectors/signet_three_break_repro.json");
    let parsed: VectorBundle = serde_json::from_str(&raw).expect("parse vector JSON");
    (raw, parsed)
}

fn parse_u8_hex(s: &str) -> u8 {
    let trimmed = s.strip_prefix("0x").unwrap_or(s);
    u8::from_str_radix(trimmed, 16).expect("valid u8 hex")
}

fn parse_fixed_32(s: &str) -> [u8; 32] {
    let bytes = hex::decode(s).expect("valid hex");
    bytes.try_into().expect("32-byte array")
}

fn parse_state(s: &str) -> SuiteLifecycleState {
    match s {
        "S0" => SuiteLifecycleState::ActiveS0,
        "S1" => SuiteLifecycleState::IsolatedS1,
        "S2" => SuiteLifecycleState::DisabledS2,
        other => panic!("unexpected lifecycle state '{other}'"),
    }
}

fn read_compact_size(data: &[u8], cursor: &mut usize) -> usize {
    let first = data[*cursor];
    *cursor += 1;
    match first {
        0x00..=0xfc => usize::from(first),
        0xfd => {
            let v = u16::from_le_bytes([data[*cursor], data[*cursor + 1]]);
            *cursor += 2;
            usize::from(v)
        }
        0xfe => {
            let v = u32::from_le_bytes([
                data[*cursor],
                data[*cursor + 1],
                data[*cursor + 2],
                data[*cursor + 3],
            ]);
            *cursor += 4;
            v as usize
        }
        0xff => {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&data[*cursor..*cursor + 8]);
            *cursor += 8;
            usize::try_from(u64::from_le_bytes(buf)).expect("u64 fits usize")
        }
    }
}

/// Parses a single-input raw SegWit v2 transaction and returns
/// `(txid_hex, wtxid_hex, prev_txid_hex, vout, outputs, witness_stack, weight_wu, vbytes)`.
#[allow(clippy::type_complexity)]
fn parse_raw_segwit_tx(
    raw: &[u8],
) -> (
    String,
    String,
    String,
    u32,
    Vec<Vec<u8>>,
    Vec<Vec<u8>>,
    usize,
    usize,
) {
    assert!(raw.len() >= 16, "raw SegWit transaction too short");
    assert_eq!(&raw[4..6], &[0x00, 0x01], "expected SegWit marker+flag");

    let mut cur = 6usize;
    let vin_count = read_compact_size(raw, &mut cur);
    assert_eq!(vin_count, 1, "vector raw tx has 1 canonical input");

    let mut prev_txid_be = [0u8; 32];
    prev_txid_be.copy_from_slice(&raw[cur..cur + 32]);
    prev_txid_be.reverse();
    cur += 32;

    let vout = u32::from_le_bytes([raw[cur], raw[cur + 1], raw[cur + 2], raw[cur + 3]]);
    cur += 4;

    let script_sig_len = read_compact_size(raw, &mut cur);
    assert_eq!(script_sig_len, 0, "SegWit input scriptSig must be empty");
    cur += 4; // sequence

    let vout_count = read_compact_size(raw, &mut cur);
    let mut outputs = Vec::with_capacity(vout_count);
    for _ in 0..vout_count {
        cur += 8; // nValue
        let spk_len = read_compact_size(raw, &mut cur);
        outputs.push(raw[cur..cur + spk_len].to_vec());
        cur += spk_len;
    }
    let vin_vout_end = cur;

    let wit_items = read_compact_size(raw, &mut cur);
    let mut witness_stack = Vec::with_capacity(wit_items);
    for _ in 0..wit_items {
        let item_len = read_compact_size(raw, &mut cur);
        witness_stack.push(raw[cur..cur + item_len].to_vec());
        cur += item_len;
    }
    let wit_end = cur;
    assert_eq!(
        wit_end + 4,
        raw.len(),
        "4-byte nLockTime must trail witness"
    );

    let mut legacy = Vec::with_capacity(4 + (vin_vout_end - 6) + 4);
    legacy.extend_from_slice(&raw[..4]);
    legacy.extend_from_slice(&raw[6..vin_vout_end]);
    legacy.extend_from_slice(&raw[wit_end..]);

    let mut txid_be = Sha256::digest(Sha256::digest(&legacy));
    txid_be.reverse();
    let mut wtxid_be = Sha256::digest(Sha256::digest(raw));
    wtxid_be.reverse();

    let witness_bytes = 2 + (wit_end - vin_vout_end);
    let weight_wu = legacy.len() * 4 + witness_bytes;
    let vbytes = weight_wu.div_ceil(4);

    (
        hex::encode(txid_be),
        hex::encode(wtxid_be),
        hex::encode(prev_txid_be),
        vout,
        outputs,
        witness_stack,
        weight_wu,
        vbytes,
    )
}

fn evaluate_vector_case(
    profile: &str,
    merkle_root: &[u8; 32],
    case: &EpochCaseVector,
) -> Result<(u32, bool), &'static str> {
    let sighash = parse_fixed_32(&case.sighash_hex);
    let single_wit: Vec<Vec<u8>> = case
        .witness_stack_hex
        .iter()
        .map(|h| hex::decode(h).expect("witness hex"))
        .collect();
    let outputs: Vec<TxOutputScript> = case
        .outputs_script_pubkey_hex
        .iter()
        .map(|h| TxOutputScript::from_raw(hex::decode(h).expect("output spk hex")))
        .collect();

    let st_c0 = parse_state(&case.policy_state.classical);
    let st_lat = parse_state(&case.policy_state.lattice);
    let st_hash = parse_state(&case.policy_state.hash);

    if profile == "default" {
        let mut policy = SuiteHealthPolicy::all_active_s0();
        policy.set_state(LEAF_VERSION_CLASSICAL, st_c0);
        policy.set_state(LEAF_VERSION_LATTICE, st_lat);
        policy.set_state(LEAF_VERSION_HASH, st_hash);

        let inputs: Vec<AgileTxInput> = (0..case.repeat_input_count)
            .map(|_| AgileTxInput {
                expected_merkle_root: *merkle_root,
                sighash,
                witness_stack: single_wit.clone(),
            })
            .collect();

        return match verify_agile_transaction(&inputs, &outputs, &policy) {
            Ok(rep) => Ok((rep.total_vcu, rep.s1_drain_enforced)),
            Err(AgileWalletError::InvalidS1DrainOutput) => Err("InvalidS1DrainOutput"),
            Err(AgileWalletError::SuiteDisabled(_)) => Err("SuiteDisabled"),
            Err(AgileWalletError::VcuBudgetExceeded { .. }) => Err("bad-blk-vcu"),
            Err(
                AgileWalletError::UnsupportedLeafVersion(_)
                | AgileWalletError::ReservedSuiteFamily(_)
                | AgileWalletError::UnsupportedAlgTag { .. },
            ) => Err("UnsupportedSuite"),
            Err(_) => Err("VerificationFailed"),
        };
    }

    // Legacy v0.3.0 transition profile (`0xc0`, `0xc2`, `0xc4`):
    assert_eq!(profile, "legacy_v030");
    if single_wit.len() < 3
        || single_wit.len() > 4
        || single_wit
            .iter()
            .any(|e| e.len() > MAX_WITNESS_ELEMENT_BYTES)
    {
        return Err("MalformedWitness");
    }
    let cb =
        CompactControlBlock::from_bytes(single_wit.last().expect("cb")).map_err(|e| match e {
            AgileWalletError::UnsupportedLeafVersion(_)
            | AgileWalletError::ReservedSuiteFamily(_)
            | AgileWalletError::UnsupportedAlgTag { .. } => "UnsupportedSuite",
            _ => "MalformedControlBlock",
        })?;
    if cb.leaf_version == LEAF_VERSION_RESERVED_STARK {
        return Err("UnsupportedSuite");
    }

    let (st, per_input_vcu) = if cb.leaf_version == LEAF_VERSION_CLASSICAL {
        (st_c0, SchnorrSecp256k1Suite::VCU_COST)
    } else if cb.leaf_version == LEAF_LATTICE_LEGACY_V030 {
        (st_lat, MlDsa44Suite::VCU_COST)
    } else if cb.leaf_version == LEAF_HASH_LEGACY_V030 {
        (st_hash, SlhDsaSha2_128sSuite::VCU_COST)
    } else {
        return Err("UnsupportedSuite");
    };

    if st == SuiteLifecycleState::DisabledS2 {
        return Err("SuiteDisabled");
    }
    let s1_enforced = st == SuiteLifecycleState::IsolatedS1;
    if s1_enforced {
        let mut has_p2mr = false;
        for out in &outputs {
            match out.classify() {
                OutputScriptKind::OpReturn => {}
                OutputScriptKind::WitnessV2P2mr(_) => has_p2mr = true,
                OutputScriptKind::LegacyOrUnupgraded => return Err("InvalidS1DrainOutput"),
            }
        }
        if !has_p2mr {
            return Err("InvalidS1DrainOutput");
        }
    }

    let leaf_script = &single_wit[single_wit.len() - 2];
    cb.verify_inclusion(leaf_script, merkle_root)
        .map_err(|_| "MerkleRootMismatch")?;

    let total_vcu = per_input_vcu
        .checked_mul(u32::try_from(case.repeat_input_count).expect("input count u32"))
        .ok_or("bad-blk-vcu")?;
    if total_vcu > MAX_BLOCK_VCU {
        return Err("bad-blk-vcu");
    }

    if cb.leaf_version == LEAF_VERSION_CLASSICAL {
        let refs: Vec<&[u8]> = single_wit.iter().map(Vec::as_slice).collect();
        verify_p2mr_spend(merkle_root, &sighash, &refs).map_err(|_| "VerificationFailed")?;
    } else {
        assert_eq!(leaf_script.len(), 36);
        assert_eq!(leaf_script[0], OP_PUSHBYTES_1);
        assert_eq!(leaf_script[2], OP_PUSHBYTES_32);
        assert_eq!(leaf_script[35], OP_CHECKAGILESIG);
        let pk_commit = &leaf_script[3..35];
        if cb.leaf_version == LEAF_LATTICE_LEGACY_V030 {
            let computed = MlDsa44Suite
                .pk_commitment(&single_wit[1])
                .map_err(|_| "VerificationFailed")?;
            if computed.as_slice() != pk_commit {
                return Err("PkCommitmentMismatch");
            }
            MlDsa44Suite
                .verify(&single_wit[1], &sighash, &single_wit[0])
                .map_err(|_| "VerificationFailed")?;
        } else {
            let computed = SlhDsaSha2_128sSuite
                .pk_commitment(&single_wit[1])
                .map_err(|_| "VerificationFailed")?;
            if computed.as_slice() != pk_commit {
                return Err("PkCommitmentMismatch");
            }
            SlhDsaSha2_128sSuite
                .verify(&single_wit[1], &sighash, &single_wit[0])
                .map_err(|_| "VerificationFailed")?;
        }
    }

    Ok((total_vcu, s1_enforced))
}

#[test]
fn test_vector_file_provenance_and_zero_secret_material() {
    let (raw, bundle) = load_vector_file();
    assert_eq!(bundle.schema_version, 1);
    assert_eq!(bundle.provenance.spec_version, "0.3.1");
    assert_eq!(bundle.provenance.max_block_weight_wu, 4_000_000);
    assert_eq!(bundle.provenance.max_block_vcu, 80_000);
    assert_eq!(bundle.provenance.git_commit.len(), 40);
    assert_eq!(bundle.provenance.libbitagile_verify_sha256.len(), 64);
    assert_eq!(bundle.profiles.len(), 2);

    let lower = raw.to_ascii_lowercase();
    for forbidden in [
        "abandon",
        "mnemonic",
        "secret_key",
        "private_key",
        "master_seed",
        "bip39_seed",
        "xprv",
        "tprv",
    ] {
        assert!(
            !lower.contains(forbidden),
            "forbidden secret/seed token '{forbidden}' found in signet_three_break_repro.json"
        );
    }
}

#[test]
fn test_merkle_tree_and_bech32m_address_reconstruction() {
    let (_, bundle) = load_vector_file();
    for prof in &bundle.profiles {
        assert_eq!(prof.network, "signet");
        assert_eq!(prof.leaves.len(), 3);

        let expected_root = parse_fixed_32(&prof.merkle_root_hex);
        let mut leaf_hashes = Vec::with_capacity(3);

        for leaf in &prof.leaves {
            let lv = parse_u8_hex(&leaf.leaf_version_hex);
            let _alg = parse_u8_hex(&leaf.alg_tag_hex);
            let script = hex::decode(&leaf.leaf_script_hex).expect("leaf script hex");
            let computed_lh = tapleaf_hash(lv, &script);
            assert_eq!(
                hex::encode(computed_lh),
                leaf.tapleaf_hash_hex,
                "TapLeaf hash mismatch on profile {}",
                prof.leaf_profile
            );
            let cb_bytes = hex::decode(&leaf.control_block_hex).expect("control block hex");
            let cb = CompactControlBlock::from_bytes(&cb_bytes).expect("valid control block");
            assert_eq!(cb.depth(), leaf.depth);
            assert_eq!(leaf.pk_commitment_hex.len(), 64);
            cb.verify_inclusion(&script, &expected_root)
                .expect("control block Merkle inclusion");
            leaf_hashes.push(computed_lh);
        }

        let depth2_branch = tapbranch_hash(&leaf_hashes[1], &leaf_hashes[2]);
        assert_eq!(hex::encode(depth2_branch), prof.tapbranch_depth2_hex);
        let recomputed_root = tapbranch_hash(&leaf_hashes[0], &depth2_branch);
        assert_eq!(recomputed_root, expected_root);

        let spk = encode_p2mr_script_pubkey(&expected_root);
        assert_eq!(hex::encode(spk), prof.script_pubkey_hex);

        let addr = encode_p2mr_address(AgileNetwork::Signet, &expected_root).expect("encode addr");
        assert_eq!(addr, prof.signet_bech32m_address);
        let decoded_root =
            decode_p2mr_address(&addr, AgileNetwork::Signet).expect("decode signet addr");
        assert!(
            decode_p2mr_address(&addr, AgileNetwork::Mainnet).is_err(),
            "signet tb1z address must reject mainnet HRP"
        );
        assert_eq!(decoded_root, expected_root);
    }
}

#[test]
fn test_raw_segwit_tx_serialization_and_weight_accounting() {
    let (_, bundle) = load_vector_file();
    for prof in &bundle.profiles {
        for case in &prof.epochs {
            assert!(!case.description.is_empty());
            assert!(case.simulated_block_height > 0);
            assert_eq!(case.utxo_spent.amount_sats, 100_000_000);

            let raw_tx = hex::decode(&case.tx_hex).expect("raw tx hex");
            let (txid, wtxid, prev_txid, vout, outs, wit, wu, vb) = parse_raw_segwit_tx(&raw_tx);

            assert_eq!(txid, case.txid, "txid mismatch in {}", case.case_id);
            assert_eq!(wtxid, case.wtxid, "wtxid mismatch in {}", case.case_id);
            assert_eq!(prev_txid, case.utxo_spent.prev_txid_hex);
            assert_eq!(vout, case.utxo_spent.vout);
            assert_eq!(wu, case.tx_weight_wu, "weight mismatch in {}", case.case_id);
            assert_eq!(vb, case.tx_vbytes, "vbytes mismatch in {}", case.case_id);

            let out_hexes: Vec<String> = outs.iter().map(hex::encode).collect();
            assert_eq!(out_hexes, case.outputs_script_pubkey_hex);
            let wit_hexes: Vec<String> = wit.iter().map(hex::encode).collect();
            assert_eq!(wit_hexes, case.witness_stack_hex);
        }
    }
}

#[test]
fn test_all_positive_and_negative_three_break_consensus_vectors() {
    let (_, bundle) = load_vector_file();
    let mut positive_count = 0usize;
    let mut negative_count = 0usize;

    for prof in &bundle.profiles {
        let root = parse_fixed_32(&prof.merkle_root_hex);
        for case in &prof.epochs {
            assert!(case.epoch >= 1 && case.epoch <= 4);
            let res = evaluate_vector_case(&prof.leaf_profile, &root, case);
            if case.expected_valid {
                let (vcu, s1_enforced) = res.unwrap_or_else(|e| {
                    panic!("expected valid case {} to pass, got {e}", case.case_id)
                });
                assert_eq!(vcu, case.expected_vcu, "VCU mismatch in {}", case.case_id);
                assert_eq!(
                    s1_enforced, case.expected_s1_drain_enforced,
                    "S1 drain flag mismatch in {}",
                    case.case_id
                );
                assert!(case.expected_reject_reason.is_none());
                positive_count += 1;
            } else {
                let expected_reason = case
                    .expected_reject_reason
                    .as_deref()
                    .expect("negative vector must declare expected_reject_reason");
                let actual_reason = res.expect_err(&format!(
                    "expected negative case {} to fail with {expected_reason}",
                    case.case_id
                ));
                assert_eq!(
                    actual_reason, expected_reason,
                    "reject reason mismatch in {}",
                    case.case_id
                );
                negative_count += 1;
            }
        }
    }

    assert_eq!(positive_count, 8, "4 positive epochs x 2 profiles");
    assert_eq!(negative_count, 14, "7 negative cases x 2 profiles");
}
