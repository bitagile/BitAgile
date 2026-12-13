#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

//! Deterministic generator for `tests/vectors/signet_three_break_repro.json` (`Spec 01 Draft v0.3.1`).
//!
//! Exports 22 public verification test vectors (4 positive epochs + 7 negative consensus assertions
//! across canonical `default` `(0xc0, 0xc8, 0xca)` and transition `legacy_v030` `(0xc0, 0xc2, 0xc4)`
//! leaf profiles) with zero mnemonics, zero seeds, and zero private keys in the serialized output.

use std::env;

use agile_p2mr_wallet::{
    derive_address_bundle, encode_compact_size, encode_p2mr_address, encode_p2mr_script_pubkey,
    mnemonic_to_bip39_seed, tapbranch_hash, tapleaf_hash, AgileLeaf, AgileNetwork,
    CompactControlBlock, KeyRole, MasterExtendedSeed, OutputScriptKind, TxOutputScript,
    HARDENED_BIT, LEAF_VERSION_CLASSICAL, LEAF_VERSION_HASH, LEAF_VERSION_LATTICE, MAX_BLOCK_VCU,
    OP_CHECKAGILESIG, OP_PUSHBYTES_1, OP_PUSHBYTES_32,
};
use agile_primitives::{
    AgileCryptoSuite, MlDsa44Suite, SchnorrSecp256k1Suite, SignContext, SlhDsaSha2_128sSuite,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

const LEAF_LATTICE_LEGACY_V030: u8 = 0xc2;
const LEAF_HASH_LEGACY_V030: u8 = 0xc4;

#[derive(Serialize)]
struct VectorBundle {
    schema_version: u32,
    provenance: Provenance,
    profiles: Vec<ProfileVectorSet>,
}

#[derive(Serialize)]
struct Provenance {
    spec_version: &'static str,
    git_commit: String,
    libbitagile_verify_sha256: String,
    max_block_weight_wu: usize,
    max_block_vcu: u32,
}

#[derive(Serialize)]
struct ProfileVectorSet {
    leaf_profile: &'static str,
    network: &'static str,
    signet_bech32m_address: String,
    script_pubkey_hex: String,
    merkle_root_hex: String,
    tapbranch_depth2_hex: String,
    leaves: Vec<LeafDescriptor>,
    epochs: Vec<EpochCaseVector>,
}

#[derive(Serialize)]
struct LeafDescriptor {
    leaf_version_hex: String,
    alg_tag_hex: String,
    depth: usize,
    pk_commitment_hex: String,
    leaf_script_hex: String,
    tapleaf_hash_hex: String,
    control_block_hex: String,
}

#[derive(Serialize)]
struct PolicyStateJson {
    classical: &'static str,
    lattice: &'static str,
    hash: &'static str,
}

#[derive(Serialize)]
struct UtxoSpentJson {
    prev_txid_hex: String,
    vout: u32,
    amount_sats: u64,
}

#[derive(Serialize)]
struct EpochCaseVector {
    case_id: String,
    epoch: u32,
    description: &'static str,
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
    expected_reject_reason: Option<&'static str>,
    expected_vcu: u32,
    expected_s1_drain_enforced: bool,
    tx_weight_wu: usize,
    tx_vbytes: usize,
}

fn append_compact_size(out: &mut Vec<u8>, len: usize) {
    let (buf, n) = encode_compact_size(len);
    out.extend_from_slice(&buf[..n]);
}

fn serialize_single_input_tx(
    witness_stack: &[Vec<u8>],
    outputs: &[TxOutputScript],
) -> (String, String, String, String, usize, usize) {
    let mut non_wit = Vec::new();
    non_wit.extend_from_slice(&2i32.to_le_bytes());
    append_compact_size(&mut non_wit, 1);

    let mut prev_txid_le = [0x5au8; 32];
    prev_txid_le[0] = 0x00;
    prev_txid_le[1] = 0x00;
    let mut prev_txid_be = prev_txid_le;
    prev_txid_be.reverse();

    non_wit.extend_from_slice(&prev_txid_le);
    non_wit.extend_from_slice(&0u32.to_le_bytes());
    non_wit.push(0x00);
    non_wit.extend_from_slice(&0xffff_fffdu32.to_le_bytes());

    append_compact_size(&mut non_wit, outputs.len());
    for out in outputs {
        let val = if out.classify() == OutputScriptKind::OpReturn {
            0u64
        } else {
            100_000_000u64
        };
        non_wit.extend_from_slice(&val.to_le_bytes());
        append_compact_size(&mut non_wit, out.as_bytes().len());
        non_wit.extend_from_slice(out.as_bytes());
    }

    let locktime = 0u32.to_le_bytes();
    let mut legacy = non_wit.clone();
    legacy.extend_from_slice(&locktime);

    let mut txid_be = Sha256::digest(Sha256::digest(&legacy));
    txid_be.reverse();

    let mut full = Vec::new();
    full.extend_from_slice(&non_wit[..4]);
    full.extend_from_slice(&[0x00, 0x01]);
    full.extend_from_slice(&non_wit[4..]);

    let mut wit_payload = Vec::new();
    append_compact_size(&mut wit_payload, witness_stack.len());
    for item in witness_stack {
        append_compact_size(&mut wit_payload, item.len());
        wit_payload.extend_from_slice(item);
    }
    full.extend_from_slice(&wit_payload);
    full.extend_from_slice(&locktime);

    let mut wtxid_be = Sha256::digest(Sha256::digest(&full));
    wtxid_be.reverse();

    let witness_bytes = 2 + wit_payload.len();
    let weight_wu = legacy.len() * 4 + witness_bytes;
    let vbytes = weight_wu.div_ceil(4);

    (
        hex::encode(full),
        hex::encode(txid_be),
        hex::encode(wtxid_be),
        hex::encode(prev_txid_be),
        weight_wu,
        vbytes,
    )
}

#[allow(clippy::too_many_arguments)]
fn make_case(
    prof: &'static str,
    suffix: &'static str,
    epoch: u32,
    description: &'static str,
    height: u32,
    pol: (&'static str, &'static str, &'static str),
    sighash: &[u8; 32],
    witness_stack: &[Vec<u8>],
    outputs: &[TxOutputScript],
    repeat_input_count: usize,
    expected_valid: bool,
    expected_reject_reason: Option<&'static str>,
    expected_vcu: u32,
    expected_s1_drain_enforced: bool,
) -> EpochCaseVector {
    let (tx_hex, txid, wtxid, prev_txid_hex, tx_weight_wu, tx_vbytes) =
        serialize_single_input_tx(witness_stack, outputs);
    EpochCaseVector {
        case_id: format!("{prof}_{suffix}"),
        epoch,
        description,
        simulated_block_height: height,
        policy_state: PolicyStateJson {
            classical: pol.0,
            lattice: pol.1,
            hash: pol.2,
        },
        utxo_spent: UtxoSpentJson {
            prev_txid_hex,
            vout: 0,
            amount_sats: 100_000_000,
        },
        tx_hex,
        txid,
        wtxid,
        sighash_hex: hex::encode(sighash),
        outputs_script_pubkey_hex: outputs.iter().map(|o| hex::encode(o.as_bytes())).collect(),
        witness_stack_hex: witness_stack.iter().map(hex::encode).collect(),
        repeat_input_count,
        expected_valid,
        expected_reject_reason,
        expected_vcu,
        expected_s1_drain_enforced,
        tx_weight_wu,
        tx_vbytes,
    }
}

fn build_profile_vectors(prof_name: &'static str, lat_lv: u8, hash_lv: u8) -> ProfileVectorSet {
    let demo_phrase = format!("{} about", ["abandon"; 11].join(" "));
    let seed = mnemonic_to_bip39_seed(&demo_phrase, "");
    let master = MasterExtendedSeed::from_bip39_seed(&seed).expect("master");
    let bundle = derive_address_bundle(
        &master,
        AgileNetwork::Signet,
        HARDENED_BIT,
        KeyRole::ExternalReceive,
        HARDENED_BIT,
    )
    .expect("bundle");

    let c0_commit = SchnorrSecp256k1Suite
        .pk_commitment(&bundle.schnorr.public_key)
        .expect("c0 commit");
    let ml_commit = MlDsa44Suite
        .pk_commitment(&bundle.mldsa44.public_key)
        .expect("ml commit");
    let slh_commit = SlhDsaSha2_128sSuite
        .pk_commitment(&bundle.slhdsa_sha2_128s.public_key)
        .expect("slh commit");

    let c0_leaf = AgileLeaf::new_classical_schnorr(&bundle.schnorr.public_key).expect("c0 leaf");

    let mut ml_script = Vec::with_capacity(36);
    ml_script.push(OP_PUSHBYTES_1);
    ml_script.push(MlDsa44Suite::ALG_TAG);
    ml_script.push(OP_PUSHBYTES_32);
    ml_script.extend_from_slice(&ml_commit);
    ml_script.push(OP_CHECKAGILESIG);

    let mut slh_script = Vec::with_capacity(36);
    slh_script.push(OP_PUSHBYTES_1);
    slh_script.push(SlhDsaSha2_128sSuite::ALG_TAG);
    slh_script.push(OP_PUSHBYTES_32);
    slh_script.extend_from_slice(&slh_commit);
    slh_script.push(OP_CHECKAGILESIG);

    let h_c0 = tapleaf_hash(LEAF_VERSION_CLASSICAL, &c0_leaf.script);
    let h_lat = tapleaf_hash(lat_lv, &ml_script);
    let h_hash = tapleaf_hash(hash_lv, &slh_script);

    let depth2_branch = tapbranch_hash(&h_lat, &h_hash);
    let merkle_root = tapbranch_hash(&h_c0, &depth2_branch);
    let spk = encode_p2mr_script_pubkey(&merkle_root);
    let addr = encode_p2mr_address(AgileNetwork::Signet, &merkle_root).expect("signet addr");

    let cb_c0 = CompactControlBlock::new(LEAF_VERSION_CLASSICAL, vec![depth2_branch])
        .expect("cb c0")
        .to_bytes();
    let cb_lat = CompactControlBlock::new(lat_lv, vec![h_hash, h_c0])
        .expect("cb lat")
        .to_bytes();
    let cb_hash = CompactControlBlock::new(hash_lv, vec![h_lat, h_c0])
        .expect("cb hash")
        .to_bytes();

    let sighash = [0x42u8; 32];
    let ctx = SignContext::stateless(sighash);
    let sig_c0 = SchnorrSecp256k1Suite
        .sign(&bundle.schnorr.secret_key, &ctx)
        .expect("sig c0");
    let sig_lat = MlDsa44Suite
        .sign(&bundle.mldsa44.secret_key, &ctx)
        .expect("sig lat");
    let sig_hash = SlhDsaSha2_128sSuite
        .sign(&bundle.slhdsa_sha2_128s.secret_key, &ctx)
        .expect("sig hash");

    let wit_c0 = vec![sig_c0, c0_leaf.script.clone(), cb_c0.clone()];
    let wit_lat = vec![
        sig_lat,
        bundle.mldsa44.public_key.clone(),
        ml_script.clone(),
        cb_lat.clone(),
    ];
    let wit_hash = vec![
        sig_hash,
        bundle.slhdsa_sha2_128s.public_key.clone(),
        slh_script.clone(),
        cb_hash.clone(),
    ];

    let mut cb_c6 = cb_c0.clone();
    cb_c6[0] = 0xc7;
    let wit_c6 = vec![wit_c0[0].clone(), wit_c0[1].clone(), cb_c6];

    let out_self = vec![TxOutputScript::p2mr_from_root(&merkle_root)];
    let out_self_healing = vec![
        TxOutputScript::p2mr_from_root(&depth2_branch),
        TxOutputScript::op_return(b"bitagile-epoch-tag"),
    ];
    let out_p2wpkh = vec![TxOutputScript::legacy_p2wpkh(&[0x77u8; 20])];
    let out_p2tr = vec![TxOutputScript::legacy_p2tr(&[0x88u8; 32])];
    let out_opret_only = vec![TxOutputScript::op_return(b"bitagile-opret-only")];

    let leaves = vec![
        LeafDescriptor {
            leaf_version_hex: format!("{LEAF_VERSION_CLASSICAL:#04x}"),
            alg_tag_hex: format!("{:#04x}", SchnorrSecp256k1Suite::ALG_TAG),
            depth: 1,
            pk_commitment_hex: hex::encode(c0_commit),
            leaf_script_hex: hex::encode(&c0_leaf.script),
            tapleaf_hash_hex: hex::encode(h_c0),
            control_block_hex: hex::encode(&cb_c0),
        },
        LeafDescriptor {
            leaf_version_hex: format!("{lat_lv:#04x}"),
            alg_tag_hex: format!("{:#04x}", MlDsa44Suite::ALG_TAG),
            depth: 2,
            pk_commitment_hex: hex::encode(ml_commit),
            leaf_script_hex: hex::encode(&ml_script),
            tapleaf_hash_hex: hex::encode(h_lat),
            control_block_hex: hex::encode(&cb_lat),
        },
        LeafDescriptor {
            leaf_version_hex: format!("{hash_lv:#04x}"),
            alg_tag_hex: format!("{:#04x}", SlhDsaSha2_128sSuite::ALG_TAG),
            depth: 2,
            pk_commitment_hex: hex::encode(slh_commit),
            leaf_script_hex: hex::encode(&slh_script),
            tapleaf_hash_hex: hex::encode(h_hash),
            control_block_hex: hex::encode(&cb_hash),
        },
    ];

    let epochs = vec![
        make_case(
            prof_name,
            "epoch1_all_s0_schnorr_valid",
            1,
            "Epoch 1 (All S0): classical 0xc0 depth-1 Schnorr spend",
            50,
            ("S0", "S0", "S0"),
            &sighash,
            &wit_c0,
            &out_self,
            1,
            true,
            None,
            10,
            false,
        ),
        make_case(
            prof_name,
            "epoch2_break1_s1_self_healing_drain_valid",
            2,
            "Epoch 2 (Break 1, 0xc0 = S1): self-healing Witness v2 P2MR drain with OP_RETURN tag",
            120,
            ("S1", "S0", "S0"),
            &sighash,
            &wit_c0,
            &out_self_healing,
            1,
            true,
            None,
            10,
            true,
        ),
        make_case(
            prof_name,
            "epoch3_break2_s2_lattice_mldsa44_failover_valid",
            3,
            "Epoch 3 (Break 2, 0xc0 = S2): zero-address-change ML-DSA-44 depth-2 failover spend",
            210,
            ("S2", "S0", "S0"),
            &sighash,
            &wit_lat,
            &out_self,
            1,
            true,
            None,
            15,
            false,
        ),
        make_case(
            prof_name,
            "epoch4_break3_canary_s2_hash_slhdsa_failover_valid",
            4,
            "Epoch 4 (Break 3, classical + lattice = S2): stateless SLH-DSA-SHA2-128s depth-2 failover spend",
            240,
            ("S2", "S2", "S0"),
            &sighash,
            &wit_hash,
            &out_self,
            1,
            true,
            None,
            60,
            false,
        ),
        make_case(
            prof_name,
            "epoch2_negative_s1_to_legacy_p2wpkh",
            2,
            "Negative: S1 0xc0 input paying to legacy Witness v0 P2WPKH rejected",
            121,
            ("S1", "S0", "S0"),
            &sighash,
            &wit_c0,
            &out_p2wpkh,
            1,
            false,
            Some("InvalidS1DrainOutput"),
            0,
            true,
        ),
        make_case(
            prof_name,
            "epoch2_negative_s1_to_legacy_p2tr",
            2,
            "Negative: S1 0xc0 input paying to legacy Witness v1 P2TR rejected",
            122,
            ("S1", "S0", "S0"),
            &sighash,
            &wit_c0,
            &out_p2tr,
            1,
            false,
            Some("InvalidS1DrainOutput"),
            0,
            true,
        ),
        make_case(
            prof_name,
            "epoch2_negative_s1_to_op_return_only",
            2,
            "Negative: S1 0xc0 input with OP_RETURN-only outputs and no P2MR destination rejected",
            123,
            ("S1", "S0", "S0"),
            &sighash,
            &wit_c0,
            &out_opret_only,
            1,
            false,
            Some("InvalidS1DrainOutput"),
            0,
            true,
        ),
        make_case(
            prof_name,
            "epoch3_negative_disabled_0xc0_rejected",
            3,
            "Negative: S2 disabled 0xc0 Schnorr spend rejected with SuiteDisabled",
            211,
            ("S2", "S0", "S0"),
            &sighash,
            &wit_c0,
            &out_self,
            1,
            false,
            Some("SuiteDisabled"),
            0,
            false,
        ),
        make_case(
            prof_name,
            "epoch4_negative_canary_disabled_lattice_rejected",
            4,
            "Negative: Canary-tripped S2 lattice ML-DSA-44 spend rejected with SuiteDisabled",
            241,
            ("S2", "S2", "S0"),
            &sighash,
            &wit_lat,
            &out_self,
            1,
            false,
            Some("SuiteDisabled"),
            0,
            false,
        ),
        make_case(
            prof_name,
            "epoch4_negative_bad_blk_vcu_cap_80040",
            4,
            "Negative: 1,334 x 60 VCU = 80,040 VCU exceeds 80,000 VCU block budget (bad-blk-vcu)",
            242,
            ("S2", "S2", "S0"),
            &sighash,
            &wit_hash,
            &out_self,
            1334,
            false,
            Some("bad-blk-vcu"),
            80040,
            false,
        ),
        make_case(
            prof_name,
            "negative_reserved_0xc6_leaf_adr0001_rejected",
            1,
            "Negative: Reserved 0xc6 proof-verifier leaf version rejected per ADR 0001",
            51,
            ("S0", "S0", "S0"),
            &sighash,
            &wit_c6,
            &out_self,
            1,
            false,
            Some("UnsupportedSuite"),
            0,
            false,
        ),
    ];

    ProfileVectorSet {
        leaf_profile: prof_name,
        network: "signet",
        signet_bech32m_address: addr,
        script_pubkey_hex: hex::encode(spk),
        merkle_root_hex: hex::encode(merkle_root),
        tapbranch_depth2_hex: hex::encode(depth2_branch),
        leaves,
        epochs,
    }
}

fn main() {
    let git_commit = env::var("BITAGILE_GIT_COMMIT").unwrap_or_else(|_| "0".repeat(40));
    let lib_sha256 = env::var("BITAGILE_LIB_SHA256").unwrap_or_else(|_| "0".repeat(64));

    let bundle = VectorBundle {
        schema_version: 1,
        provenance: Provenance {
            spec_version: "0.3.1",
            git_commit,
            libbitagile_verify_sha256: lib_sha256,
            max_block_weight_wu: 4_000_000,
            max_block_vcu: MAX_BLOCK_VCU,
        },
        profiles: vec![
            build_profile_vectors("default", LEAF_VERSION_LATTICE, LEAF_VERSION_HASH),
            build_profile_vectors(
                "legacy_v030",
                LEAF_LATTICE_LEGACY_V030,
                LEAF_HASH_LEGACY_V030,
            ),
        ],
    };

    println!(
        "{}",
        serde_json::to_string_pretty(&bundle).expect("serialize vector bundle")
    );
}
