//! Deterministic fixture exporter for the C++20 AddressSanitizer + UndefinedBehaviorSanitizer
//! Signet block/mempool consensus test harness (`inquisition/tests/inquisition_consensus_asan_test.cpp`).
//!
//! Emits real FIPS 204 `ML-DSA-44`, FIPS 205 `SLH-DSA-SHA2-128s`, and BIP-340 `Schnorr` signed
//! Witness v2 `P2MR` spend packages for both canonical Spec 01 v0.3.1 `(0xc0, 0xc8, 0xca)` (`default`)
//! and legacy v0.3.0 `(0xc0, 0xc2, 0xc4)` (`legacy_v030`) leaf profiles.

use agile_p2mr_wallet::{
    derive_address_bundle, mnemonic_to_bip39_seed, tapbranch_hash, tapleaf_hash, AgileNetwork,
    CompactControlBlock, FailoverSelector, KeyRole, MasterExtendedSeed, SuiteHealthPolicy,
    TxOutputScript, HARDENED_BIT, LEAF_VERSION_CLASSICAL, LEAF_VERSION_LATTICE, OP_CHECKAGILESIG,
    OP_PUSHBYTES_1, OP_PUSHBYTES_32,
};
use agile_primitives::{
    AgileCryptoSuite, MlDsa44Suite, SignContext, SlhDsaSha2_128sSuite, SuiteLifecycleState,
};
use bitagile_verify::{BITAGILE_LEAF_HASH_LEGACY_V030, BITAGILE_LEAF_LATTICE_LEGACY_V030};
use serde::Serialize;

const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

#[derive(Serialize)]
struct SignedWitnessFixture {
    suite_label: &'static str,
    merkle_root_hex: String,
    script_pubkey_hex: String,
    sighash_hex: String,
    expected_vcu: u32,
    witness_hex: Vec<String>,
}

#[derive(Serialize)]
struct DrillVectorsBundle {
    upgraded_p2mr_output_hex: String,
    legacy_p2wpkh_output_hex: String,
    legacy_p2tr_output_hex: String,
    op_return_output_hex: String,
    default_0xc0: SignedWitnessFixture,
    default_0xc8_mldsa44: SignedWitnessFixture,
    default_0xca_slhdsa: SignedWitnessFixture,
    legacy_0xc2_mldsa44: SignedWitnessFixture,
    legacy_0xc4_slhdsa: SignedWitnessFixture,
}

fn encode_hex_stack(stack: &[Vec<u8>]) -> Vec<String> {
    stack.iter().map(hex::encode).collect()
}

fn main() {
    let seed = mnemonic_to_bip39_seed(TEST_MNEMONIC, "");
    let master = MasterExtendedSeed::from_bip39_seed(&seed).expect("valid master");
    let bundle = derive_address_bundle(
        &master,
        AgileNetwork::Regtest,
        HARDENED_BIT,
        KeyRole::ExternalReceive,
        HARDENED_BIT,
    )
    .expect("derive bundle");

    let merkle_root = *bundle.tree.merkle_root();
    let spk = bundle.tree.script_pubkey();
    let sighash = [0x42u8; 32];

    let upgraded_out = TxOutputScript::p2mr_from_root(&[0xaa; 32]);
    let legacy_p2wpkh = TxOutputScript::legacy_p2wpkh(&[0xbb; 20]);
    let legacy_p2tr = TxOutputScript::legacy_p2tr(&[0xcc; 32]);
    let op_return = TxOutputScript::op_return(b"bitagile-signet-drain");

    // 1. 0xc0 Schnorr (All S0)
    let mut policy = SuiteHealthPolicy::all_active_s0();
    let pkg_c0 = FailoverSelector::build_spend_package(
        &bundle,
        &sighash,
        std::slice::from_ref(&upgraded_out),
        &policy,
    )
    .expect("0xc0 spend");

    // 2. Canonical 0xc8 ML-DSA-44 (0xc0 DisabledS2)
    policy.set_state(LEAF_VERSION_CLASSICAL, SuiteLifecycleState::DisabledS2);
    let pkg_c8 = FailoverSelector::build_spend_package(
        &bundle,
        &sighash,
        std::slice::from_ref(&upgraded_out),
        &policy,
    )
    .expect("0xc8 spend");

    // 3. Canonical 0xca SLH-DSA-SHA2-128s (0xc0 + 0xc8 DisabledS2)
    policy.set_state(LEAF_VERSION_LATTICE, SuiteLifecycleState::DisabledS2);
    let pkg_ca = FailoverSelector::build_spend_package(
        &bundle,
        &sighash,
        std::slice::from_ref(&upgraded_out),
        &policy,
    )
    .expect("0xca spend");

    // 4. Legacy v0.3.0 wire profile (0xc2 ML-DSA-44 + 0xc4 SLH-DSA-SHA2-128s under K1 keys)
    let ml_commit = MlDsa44Suite
        .pk_commitment(&bundle.mldsa44.public_key)
        .expect("mldsa commit");
    let slh_commit = SlhDsaSha2_128sSuite
        .pk_commitment(&bundle.slhdsa_sha2_128s.public_key)
        .expect("slh commit");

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

    let h_c2 = tapleaf_hash(BITAGILE_LEAF_LATTICE_LEGACY_V030, &ml_script);
    let h_c4 = tapleaf_hash(BITAGILE_LEAF_HASH_LEGACY_V030, &slh_script);
    let legacy_root = tapbranch_hash(&h_c2, &h_c4);
    let legacy_spk = TxOutputScript::p2mr_from_root(&legacy_root);

    let cb_c2 = CompactControlBlock::new(BITAGILE_LEAF_LATTICE_LEGACY_V030, vec![h_c4])
        .expect("0xc2 cb")
        .to_bytes();
    let cb_c4 = CompactControlBlock::new(BITAGILE_LEAF_HASH_LEGACY_V030, vec![h_c2])
        .expect("0xc4 cb")
        .to_bytes();

    let sig_c2 = MlDsa44Suite
        .sign(&bundle.mldsa44.secret_key, &SignContext::stateless(sighash))
        .expect("0xc2 sign");
    let sig_c4 = SlhDsaSha2_128sSuite
        .sign(
            &bundle.slhdsa_sha2_128s.secret_key,
            &SignContext::stateless(sighash),
        )
        .expect("0xc4 sign");

    let out_bundle = DrillVectorsBundle {
        upgraded_p2mr_output_hex: hex::encode(upgraded_out.as_bytes()),
        legacy_p2wpkh_output_hex: hex::encode(legacy_p2wpkh.as_bytes()),
        legacy_p2tr_output_hex: hex::encode(legacy_p2tr.as_bytes()),
        op_return_output_hex: hex::encode(op_return.as_bytes()),
        default_0xc0: SignedWitnessFixture {
            suite_label: "0xc0_schnorr",
            merkle_root_hex: hex::encode(merkle_root),
            script_pubkey_hex: hex::encode(spk),
            sighash_hex: hex::encode(sighash),
            expected_vcu: 10,
            witness_hex: encode_hex_stack(&pkg_c0.witness_stack),
        },
        default_0xc8_mldsa44: SignedWitnessFixture {
            suite_label: "0xc8_mldsa44",
            merkle_root_hex: hex::encode(merkle_root),
            script_pubkey_hex: hex::encode(spk),
            sighash_hex: hex::encode(sighash),
            expected_vcu: 15,
            witness_hex: encode_hex_stack(&pkg_c8.witness_stack),
        },
        default_0xca_slhdsa: SignedWitnessFixture {
            suite_label: "0xca_slhdsa_sha2_128s",
            merkle_root_hex: hex::encode(merkle_root),
            script_pubkey_hex: hex::encode(spk),
            sighash_hex: hex::encode(sighash),
            expected_vcu: 60,
            witness_hex: encode_hex_stack(&pkg_ca.witness_stack),
        },
        legacy_0xc2_mldsa44: SignedWitnessFixture {
            suite_label: "0xc2_mldsa44_legacy_v030",
            merkle_root_hex: hex::encode(legacy_root),
            script_pubkey_hex: hex::encode(legacy_spk.as_bytes()),
            sighash_hex: hex::encode(sighash),
            expected_vcu: 15,
            witness_hex: encode_hex_stack(&[
                sig_c2,
                bundle.mldsa44.public_key.clone(),
                ml_script,
                cb_c2,
            ]),
        },
        legacy_0xc4_slhdsa: SignedWitnessFixture {
            suite_label: "0xc4_slhdsa_legacy_v030",
            merkle_root_hex: hex::encode(legacy_root),
            script_pubkey_hex: hex::encode(legacy_spk.as_bytes()),
            sighash_hex: hex::encode(sighash),
            expected_vcu: 60,
            witness_hex: encode_hex_stack(&[
                sig_c4,
                bundle.slhdsa_sha2_128s.public_key.clone(),
                slh_script,
                cb_c4,
            ]),
        },
    };

    let json = serde_json::to_string_pretty(&out_bundle).expect("serialize drill vectors");
    println!("{json}");
}
