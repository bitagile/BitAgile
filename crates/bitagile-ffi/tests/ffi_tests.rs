use std::ptr;

use agile_p2mr_wallet::{
    derive_address_bundle, mnemonic_to_bip39_seed, tapbranch_hash, tapleaf_hash, AgileNetwork,
    CompactControlBlock, FailoverSelector, KeyRole, MasterExtendedSeed, SuiteHealthPolicy,
    TxOutputScript, HARDENED_BIT, LEAF_VERSION_CLASSICAL, LEAF_VERSION_HASH, LEAF_VERSION_LATTICE,
    OP_CHECKAGILESIG, OP_PUSHBYTES_1, OP_PUSHBYTES_32,
};
use agile_primitives::{
    AgileCryptoSuite, MlDsa44Suite, SignContext, SlhDsaSha2_128sSuite, SuiteLifecycleState,
};
use bitagile_verify::{
    bitagile_abi_version, bitagile_check_s1_drain_outputs, bitagile_compute_tapbranch_hash,
    bitagile_compute_tapleaf_hash, bitagile_ffi_self_test_catch_unwind,
    bitagile_verify_op_checkagilesig, bitagile_verify_p2mr_root, bitagile_verify_p2mr_witness,
    bitagile_verify_schnorr_tapscript, bitagile_verify_transaction, BitAgileByteSlice,
    BitAgilePolicyConfig, BitAgileTxInputFfi, BITAGILE_ABI_VERSION,
    BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT, BITAGILE_ERR_MALFORMED_CONTROL_BLOCK,
    BITAGILE_ERR_MERKLE_ROOT_MISMATCH, BITAGILE_ERR_NULL_OR_BOUNDS, BITAGILE_ERR_PANIC,
    BITAGILE_ERR_PK_COMMITMENT_MISMATCH, BITAGILE_ERR_SIG_VERIFICATION_FAILED,
    BITAGILE_ERR_SUITE_DISABLED, BITAGILE_ERR_UNSUPPORTED_SUITE, BITAGILE_ERR_VCU_BUDGET_EXCEEDED,
    BITAGILE_FFI_MAX_SLICE_BYTES, BITAGILE_LEAF_HASH_BIP441_COMPAT,
    BITAGILE_LEAF_LATTICE_BIP441_COMPAT, BITAGILE_LEAF_PROFILE_BIP441_COMPAT,
    BITAGILE_LEAF_PROFILE_DEFAULT, BITAGILE_OK, BITAGILE_STATE_ACTIVE_S0,
    BITAGILE_STATE_DISABLED_S2, BITAGILE_STATE_ISOLATED_S1,
};

const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn to_ffi_slices(vecs: &[Vec<u8>]) -> Vec<BitAgileByteSlice> {
    vecs.iter()
        .map(|v| BitAgileByteSlice {
            ptr: v.as_ptr(),
            len: v.len(),
        })
        .collect()
}

#[test]
fn ffi_abi_version_and_catch_unwind_contract() {
    assert_eq!(bitagile_abi_version(), BITAGILE_ABI_VERSION);
    assert_eq!(bitagile_ffi_self_test_catch_unwind(0), BITAGILE_OK);
    assert_eq!(bitagile_ffi_self_test_catch_unwind(1), BITAGILE_ERR_PANIC);
}

#[test]
fn ffi_null_and_bounds_defenses() {
    let dummy = [0x11u8; 32];
    let mut out32 = [0u8; 32];
    let mut out_u8 = 0u8;
    let mut out_u32 = 0u32;
    let policy = BitAgilePolicyConfig::default();
    assert_eq!(policy.leaf_profile, BITAGILE_LEAF_PROFILE_DEFAULT);

    assert_eq!(
        bitagile_compute_tapleaf_hash(0xc0, ptr::null(), 10, out32.as_mut_ptr()),
        BITAGILE_ERR_NULL_OR_BOUNDS
    );
    assert_eq!(
        bitagile_compute_tapleaf_hash(
            0xc0,
            dummy.as_ptr(),
            BITAGILE_FFI_MAX_SLICE_BYTES + 1,
            out32.as_mut_ptr(),
        ),
        BITAGILE_ERR_NULL_OR_BOUNDS
    );
    assert_eq!(
        bitagile_compute_tapbranch_hash(ptr::null(), dummy.as_ptr(), out32.as_mut_ptr()),
        BITAGILE_ERR_NULL_OR_BOUNDS
    );
    assert_eq!(
        bitagile_verify_p2mr_root(
            ptr::null(),
            33,
            dummy.as_ptr(),
            32,
            dummy.as_ptr(),
            1,
            &mut out_u8,
        ),
        BITAGILE_ERR_NULL_OR_BOUNDS
    );
    assert_eq!(
        bitagile_verify_schnorr_tapscript(
            dummy.as_ptr(),
            dummy.as_ptr(),
            dummy.as_ptr(),
            16_385,
            &policy,
            &mut out_u32,
            &mut out_u8,
        ),
        BITAGILE_ERR_NULL_OR_BOUNDS
    );
    assert_eq!(
        bitagile_verify_op_checkagilesig(
            0xc2,
            0x03,
            dummy.as_ptr(),
            32,
            dummy.as_ptr(),
            16_385,
            dummy.as_ptr(),
            dummy.as_ptr(),
            32,
            &policy,
            &mut out_u32,
            &mut out_u8,
        ),
        BITAGILE_ERR_NULL_OR_BOUNDS
    );
}

#[test]
fn ffi_p2mr_depth_zero_vs_bitagile_depth_one_rules() {
    let script = [0x51u8]; // OP_1
    let mut leaf_hash = [0u8; 32];
    assert_eq!(
        bitagile_compute_tapleaf_hash(0xc0, script.as_ptr(), script.len(), leaf_hash.as_mut_ptr()),
        BITAGILE_OK
    );
    assert_eq!(leaf_hash, tapleaf_hash(0xc0, &script));

    let cb_depth_zero = [0xc1u8];
    let mut out_lv = 0u8;
    // Plain BIP-360 v0.13.0 consensus (allow_depth_zero = 1) accepts m = 0!
    assert_eq!(
        bitagile_verify_p2mr_root(
            cb_depth_zero.as_ptr(),
            cb_depth_zero.len(),
            script.as_ptr(),
            script.len(),
            leaf_hash.as_ptr(),
            1,
            &mut out_lv,
        ),
        BITAGILE_OK
    );
    assert_eq!(out_lv, 0xc0);

    // Wrong Merkle root MUST fail in constant time with BITAGILE_ERR_MERKLE_ROOT_MISMATCH!
    let mut wrong_root = leaf_hash;
    wrong_root[0] ^= 0x01;
    assert_eq!(
        bitagile_verify_p2mr_root(
            cb_depth_zero.as_ptr(),
            cb_depth_zero.len(),
            script.as_ptr(),
            script.len(),
            wrong_root.as_ptr(),
            1,
            &mut out_lv,
        ),
        BITAGILE_ERR_MERKLE_ROOT_MISMATCH
    );

    // BitAgile policy / PQC mode (allow_depth_zero = 0) rejects m = 0!
    assert_eq!(
        bitagile_verify_p2mr_root(
            cb_depth_zero.as_ptr(),
            cb_depth_zero.len(),
            script.as_ptr(),
            script.len(),
            leaf_hash.as_ptr(),
            0,
            &mut out_lv,
        ),
        BITAGILE_ERR_MALFORMED_CONTROL_BLOCK
    );

    // Parity bit 0 (0xc0 instead of 0xc1) MUST fail!
    let bad_parity = [0xc0u8];
    assert_eq!(
        bitagile_verify_p2mr_root(
            bad_parity.as_ptr(),
            bad_parity.len(),
            script.as_ptr(),
            script.len(),
            leaf_hash.as_ptr(),
            1,
            &mut out_lv,
        ),
        BITAGILE_ERR_MALFORMED_CONTROL_BLOCK
    );

    // Reserved 0xc6 (0xc7 with parity bit) MUST fail!
    let reserved_cb = [0xc7u8];
    assert_eq!(
        bitagile_verify_p2mr_root(
            reserved_cb.as_ptr(),
            reserved_cb.len(),
            script.as_ptr(),
            script.len(),
            leaf_hash.as_ptr(),
            1,
            &mut out_lv,
        ),
        BITAGILE_ERR_UNSUPPORTED_SUITE
    );
}

#[test]
fn ffi_four_epoch_failover_s1_drain_vcu_and_tamper_resistance() {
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
    let sighash = [0x42u8; 32];

    let upgraded_p2mr_out = TxOutputScript::p2mr_from_root(&[0x99u8; 32])
        .as_bytes()
        .to_vec();
    let legacy_p2wpkh_out = TxOutputScript::legacy_p2wpkh(&[0x77u8; 20])
        .as_bytes()
        .to_vec();
    let op_return_out = TxOutputScript::op_return(b"drain").as_bytes().to_vec();

    // Check S1 drain output validator directly.
    let bad_outs = vec![legacy_p2wpkh_out.clone()];
    let bad_out_slices = to_ffi_slices(&bad_outs);
    assert_eq!(
        bitagile_check_s1_drain_outputs(bad_out_slices.as_ptr(), bad_out_slices.len()),
        BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT
    );

    let opret_only_outs = vec![op_return_out.clone()];
    let opret_only_slices = to_ffi_slices(&opret_only_outs);
    assert_eq!(
        bitagile_check_s1_drain_outputs(opret_only_slices.as_ptr(), opret_only_slices.len()),
        BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT
    );

    let good_drain_outs = vec![upgraded_p2mr_out.clone(), op_return_out];
    let good_drain_slices = to_ffi_slices(&good_drain_outs);
    assert_eq!(
        bitagile_check_s1_drain_outputs(good_drain_slices.as_ptr(), good_drain_slices.len()),
        BITAGILE_OK
    );

    // Epoch 1: All S0 -> 0xc0 Schnorr (10 VCU).
    let mut wallet_policy = SuiteHealthPolicy::all_active_s0();
    let pkg_e1 = FailoverSelector::build_spend_package(
        &bundle,
        &sighash,
        &[TxOutputScript::from_raw(legacy_p2wpkh_out)],
        &wallet_policy,
    )
    .expect("epoch 1 spend");
    let wit_e1 = to_ffi_slices(&pkg_e1.witness_stack);
    let mut ffi_policy = BitAgilePolicyConfig::default();
    let mut vcu = 0u32;
    let mut is_s1 = 0u8;
    assert_eq!(
        bitagile_verify_p2mr_witness(
            merkle_root.as_ptr(),
            sighash.as_ptr(),
            wit_e1.as_ptr(),
            wit_e1.len(),
            &ffi_policy,
            &mut vcu,
            &mut is_s1,
        ),
        BITAGILE_OK
    );
    assert_eq!(vcu, 10);
    assert_eq!(is_s1, 0);

    // Epoch 2: 0xc0 IsolatedS1.
    ffi_policy.state_classical = BITAGILE_STATE_ISOLATED_S1;
    let tx_in_e2 = [BitAgileTxInputFfi {
        expected_merkle_root_32: merkle_root.as_ptr(),
        sighash_32: sighash.as_ptr(),
        witness_items: wit_e1.as_ptr(),
        witness_len: wit_e1.len(),
    }];
    // Paying legacy P2WPKH under S1 MUST fail with BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT!
    assert_eq!(
        bitagile_verify_transaction(
            tx_in_e2.as_ptr(),
            tx_in_e2.len(),
            bad_out_slices.as_ptr(),
            bad_out_slices.len(),
            &ffi_policy,
            &mut vcu,
            &mut is_s1,
        ),
        BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT
    );
    // Draining into Witness v2 P2MR MUST succeed!
    assert_eq!(
        bitagile_verify_transaction(
            tx_in_e2.as_ptr(),
            tx_in_e2.len(),
            good_drain_slices.as_ptr(),
            good_drain_slices.len(),
            &ffi_policy,
            &mut vcu,
            &mut is_s1,
        ),
        BITAGILE_OK
    );
    assert_eq!(vcu, 10);
    assert_eq!(is_s1, 1);

    // Epoch 3: 0xc0 DisabledS2 -> 0xc0 rejected; failover to 0xc2 ML-DSA-44 (15 VCU).
    ffi_policy.state_classical = BITAGILE_STATE_DISABLED_S2;
    assert_eq!(
        bitagile_verify_transaction(
            tx_in_e2.as_ptr(),
            tx_in_e2.len(),
            good_drain_slices.as_ptr(),
            good_drain_slices.len(),
            &ffi_policy,
            &mut vcu,
            &mut is_s1,
        ),
        BITAGILE_ERR_SUITE_DISABLED
    );

    wallet_policy.set_state(LEAF_VERSION_CLASSICAL, SuiteLifecycleState::DisabledS2);
    let pkg_e3 = FailoverSelector::build_spend_package(
        &bundle,
        &sighash,
        &[TxOutputScript::from_raw(upgraded_p2mr_out.clone())],
        &wallet_policy,
    )
    .expect("epoch 3 ML-DSA-44 spend");
    let wit_e3 = to_ffi_slices(&pkg_e3.witness_stack);
    let tx_in_e3 = [BitAgileTxInputFfi {
        expected_merkle_root_32: merkle_root.as_ptr(),
        sighash_32: sighash.as_ptr(),
        witness_items: wit_e3.as_ptr(),
        witness_len: wit_e3.len(),
    }];
    assert_eq!(
        bitagile_verify_transaction(
            tx_in_e3.as_ptr(),
            tx_in_e3.len(),
            good_drain_slices.as_ptr(),
            good_drain_slices.len(),
            &ffi_policy,
            &mut vcu,
            &mut is_s1,
        ),
        BITAGILE_OK
    );
    assert_eq!(vcu, 15);
    assert_eq!(is_s1, 0);

    // Tampering 1 bit in ML-DSA-44 signature MUST fail!
    let mut tampered_stack = pkg_e3.witness_stack.clone();
    tampered_stack[0][10] ^= 0x01;
    let tampered_slices = to_ffi_slices(&tampered_stack);
    assert_eq!(
        bitagile_verify_p2mr_witness(
            merkle_root.as_ptr(),
            sighash.as_ptr(),
            tampered_slices.as_ptr(),
            tampered_slices.len(),
            &ffi_policy,
            &mut vcu,
            &mut is_s1,
        ),
        BITAGILE_ERR_SIG_VERIFICATION_FAILED
    );

    // Tampering 1 bit in ML-DSA-44 raw_pk MUST fail pk_commitment check!
    let mut tampered_pk_stack = pkg_e3.witness_stack.clone();
    tampered_pk_stack[1][0] ^= 0x80;
    let tampered_pk_slices = to_ffi_slices(&tampered_pk_stack);
    assert_eq!(
        bitagile_verify_p2mr_witness(
            merkle_root.as_ptr(),
            sighash.as_ptr(),
            tampered_pk_slices.as_ptr(),
            tampered_pk_slices.len(),
            &ffi_policy,
            &mut vcu,
            &mut is_s1,
        ),
        BITAGILE_ERR_PK_COMMITMENT_MISMATCH
    );

    // Epoch 4: 0xc2 also DisabledS2 -> failover to 0xc4 SLH-DSA-SHA2-128s (60 VCU).
    ffi_policy.state_lattice = BITAGILE_STATE_DISABLED_S2;
    wallet_policy.set_state(LEAF_VERSION_LATTICE, SuiteLifecycleState::DisabledS2);
    let pkg_e4 = FailoverSelector::build_spend_package(
        &bundle,
        &sighash,
        &[TxOutputScript::from_raw(upgraded_p2mr_out)],
        &wallet_policy,
    )
    .expect("epoch 4 SLH-DSA spend");
    let wit_e4 = to_ffi_slices(&pkg_e4.witness_stack);
    let tx_in_e4 = [BitAgileTxInputFfi {
        expected_merkle_root_32: merkle_root.as_ptr(),
        sighash_32: sighash.as_ptr(),
        witness_items: wit_e4.as_ptr(),
        witness_len: wit_e4.len(),
    }];
    assert_eq!(
        bitagile_verify_transaction(
            tx_in_e4.as_ptr(),
            tx_in_e4.len(),
            good_drain_slices.as_ptr(),
            good_drain_slices.len(),
            &ffi_policy,
            &mut vcu,
            &mut is_s1,
        ),
        BITAGILE_OK
    );
    assert_eq!(vcu, 60);
    assert_eq!(is_s1, 0);

    // VCU budget overflow check: 2x SLH-DSA inputs (120 VCU) against a 100-VCU remaining block budget!
    let mut tight_budget_policy = ffi_policy;
    tight_budget_policy.max_vcu_budget = 100;
    let two_slh_inputs = [tx_in_e4[0], tx_in_e4[0]];
    assert_eq!(
        bitagile_verify_transaction(
            two_slh_inputs.as_ptr(),
            two_slh_inputs.len(),
            good_drain_slices.as_ptr(),
            good_drain_slices.len(),
            &tight_budget_policy,
            &mut vcu,
            &mut is_s1,
        ),
        BITAGILE_ERR_VCU_BUDGET_EXCEEDED
    );

    let _ = LEAF_VERSION_HASH;
}

#[test]
fn ffi_bip441_collision_free_0xc8_0xca_leaf_profile() {
    let seed = mnemonic_to_bip39_seed(TEST_MNEMONIC, "");
    let master = MasterExtendedSeed::from_bip39_seed(&seed).expect("valid master");
    let bundle = derive_address_bundle(
        &master,
        AgileNetwork::Signet,
        HARDENED_BIT,
        KeyRole::ExternalReceive,
        HARDENED_BIT,
    )
    .expect("derive signet bundle");
    let sighash = [0x55u8; 32];

    let ml_commit = MlDsa44Suite
        .pk_commitment(&bundle.mldsa44.public_key)
        .expect("mldsa pk_commitment");
    let slh_commit = SlhDsaSha2_128sSuite
        .pk_commitment(&bundle.slhdsa_sha2_128s.public_key)
        .expect("slh pk_commitment");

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

    let h_ml = tapleaf_hash(BITAGILE_LEAF_LATTICE_BIP441_COMPAT, &ml_script);
    let h_slh = tapleaf_hash(BITAGILE_LEAF_HASH_BIP441_COMPAT, &slh_script);
    let mut root = [0u8; 32];
    assert_eq!(
        bitagile_compute_tapbranch_hash(h_ml.as_ptr(), h_slh.as_ptr(), root.as_mut_ptr()),
        BITAGILE_OK
    );
    assert_eq!(root, tapbranch_hash(&h_ml, &h_slh));

    let cb_ml = CompactControlBlock::new(BITAGILE_LEAF_LATTICE_BIP441_COMPAT, vec![h_slh])
        .expect("0xc8 cb")
        .to_bytes();
    let ml_sig = MlDsa44Suite
        .sign(&bundle.mldsa44.secret_key, &SignContext::stateless(sighash))
        .expect("mldsa sign");

    let stack = vec![ml_sig, bundle.mldsa44.public_key.clone(), ml_script, cb_ml];
    let stack_slices = to_ffi_slices(&stack);

    // Under default (0xc2, 0xc4) profile, 0xc8 MUST be rejected as unsupported!
    let default_policy = BitAgilePolicyConfig::default();
    let mut vcu = 0u32;
    let mut is_s1 = 0u8;
    assert_eq!(
        bitagile_verify_p2mr_witness(
            root.as_ptr(),
            sighash.as_ptr(),
            stack_slices.as_ptr(),
            stack_slices.len(),
            &default_policy,
            &mut vcu,
            &mut is_s1,
        ),
        BITAGILE_ERR_UNSUPPORTED_SUITE
    );

    // Under BITAGILE_LEAF_PROFILE_BIP441_COMPAT (0xc8, 0xca), 0xc8 verifies cleanly with 15 VCU!
    let compat_policy = BitAgilePolicyConfig {
        leaf_profile: BITAGILE_LEAF_PROFILE_BIP441_COMPAT,
        state_classical: BITAGILE_STATE_ACTIVE_S0,
        state_lattice: BITAGILE_STATE_ISOLATED_S1,
        state_hash: BITAGILE_STATE_ACTIVE_S0,
        s1_vcu_surcharge: 5,
        max_vcu_budget: 0,
    };
    let p2mr_out = vec![TxOutputScript::p2mr_from_root(&root).as_bytes().to_vec()];
    let p2mr_out_slices = to_ffi_slices(&p2mr_out);
    let tx_in = [BitAgileTxInputFfi {
        expected_merkle_root_32: root.as_ptr(),
        sighash_32: sighash.as_ptr(),
        witness_items: stack_slices.as_ptr(),
        witness_len: stack_slices.len(),
    }];
    assert_eq!(
        bitagile_verify_transaction(
            tx_in.as_ptr(),
            tx_in.len(),
            p2mr_out_slices.as_ptr(),
            p2mr_out_slices.len(),
            &compat_policy,
            &mut vcu,
            &mut is_s1,
        ),
        BITAGILE_OK
    );
    assert_eq!(vcu, 20); // 15 VCU ML-DSA-44 + 5 VCU S1 surcharge
    assert_eq!(is_s1, 1);
}
