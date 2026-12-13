use agile_p2mr_wallet::{
    decode_p2mr_address, decode_p2mr_script_pubkey, derive_address_bundle, harden_index,
    mnemonic_to_bip39_seed, verify_p2mr_spend, AgileDerivationPath, AgileLeaf, AgileNetwork,
    AgileWalletError, CompactControlBlock, KeyRole, MasterExtendedSeed, P2mrTreeBuilder,
    SuiteFamily, HARDENED_BIT, LEAF_VERSION_CLASSICAL, LEAF_VERSION_HASH, LEAF_VERSION_LATTICE,
    LEAF_VERSION_RESERVED_STARK, PURPOSE_BITAGILE_HARDENED,
};
use agile_primitives::{
    AgileCryptoSuite, HardnessAssumption, MlDsa44Suite, SchnorrSecp256k1Suite, SignContext,
    SlhDsaSha2_128sSuite,
};

const TEST_MNEMONIC_24: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon abandon abandon art";

#[test]
fn bip39_24_word_mnemonic_kat() {
    let seed_empty = mnemonic_to_bip39_seed(TEST_MNEMONIC_24, "");
    assert_eq!(
        hex::encode(*seed_empty),
        "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf70\
         5489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840"
    );

    let seed_trezor = mnemonic_to_bip39_seed(TEST_MNEMONIC_24, "TREZOR");
    assert_eq!(
        hex::encode(*seed_trezor),
        "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd30971\
         70af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"
    );
}

#[test]
fn official_bip32_test_vectors_1_2_and_3_hardened_only() {
    // Official BIP-32 Test Vector 1: m and m/0'
    let tv1_seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let tv1_master = MasterExtendedSeed::from_seed_bytes(&tv1_seed).unwrap();
    let tv1_m = tv1_master.derive_hardened_node(&[]).unwrap();
    assert_eq!(
        hex::encode(tv1_m.secret_key_bytes()),
        "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"
    );
    assert_eq!(
        hex::encode(tv1_m.chain_code_bytes()),
        "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508"
    );

    let tv1_m_0h = tv1_master.derive_hardened_node(&[HARDENED_BIT]).unwrap();
    assert_eq!(
        hex::encode(tv1_m_0h.secret_key_bytes()),
        "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"
    );
    assert_eq!(
        hex::encode(tv1_m_0h.chain_code_bytes()),
        "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141"
    );

    // Official BIP-32 Test Vector 2: 64-byte seed, hardened-only prefix m (m/0 is unhardened and must be rejected!)
    let tv2_seed: [u8; 64] = hex::decode(
        "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2\
         9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
    )
    .unwrap()
    .try_into()
    .unwrap();
    let tv2_master = MasterExtendedSeed::from_bip39_seed(&tv2_seed).unwrap();
    let tv2_m = tv2_master.derive_hardened_node(&[]).unwrap();
    assert_eq!(
        hex::encode(tv2_m.secret_key_bytes()),
        "4b03d6fc340455b363f51020ad3ecca4f0850280cf436c70c727923f6db46c3e"
    );
    assert_eq!(
        hex::encode(tv2_m.chain_code_bytes()),
        "60499f801b896d83179a4374aeb7822aaeaceaa0db1f85ee3e904c4defbd9689"
    );
    // Test Vector 2's next step is unhardened `0`; verify our guard rejects it.
    assert_eq!(
        tv2_master.derive_hardened_node(&[0]).unwrap_err(),
        AgileWalletError::UnhardenedDerivationForbidden
    );

    // Official BIP-32 Test Vector 3 (leading-zero retention): m and m/0'
    let tv3_seed: [u8; 64] = hex::decode(
        "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4ac\
         ba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be",
    )
    .unwrap()
    .try_into()
    .unwrap();
    let tv3_master = MasterExtendedSeed::from_bip39_seed(&tv3_seed).unwrap();
    let tv3_m = tv3_master.derive_hardened_node(&[]).unwrap();
    assert_eq!(
        hex::encode(tv3_m.secret_key_bytes()),
        "00ddb80b067e0d4993197fe10f2657a844a384589847602d56f0c629c81aae32"
    );
    let tv3_m_0h = tv3_master.derive_hardened_node(&[HARDENED_BIT]).unwrap();
    assert_eq!(
        hex::encode(tv3_m_0h.secret_key_bytes()),
        "491f7a2eebc7b57028e0d3faa0acda02e75c33b03c48fb288c41e2ea44e1daef"
    );
    assert_eq!(
        hex::encode(tv3_m_0h.chain_code_bytes()),
        "e5fea12a97b927fc9dc3d2cb0d1ea1cf50aa5a1fdc1f933e8906bb38df3377bd"
    );
}

#[test]
fn rejects_unhardened_indices_and_reserved_v1_suites() {
    let master = MasterExtendedSeed::from_mnemonic(TEST_MNEMONIC_24, "").unwrap();
    assert_eq!(format!("{master:?}"), "<REDACTED>");

    // Any unhardened child index (< 0x8000_0000) must fail.
    for unhardened in [0u32, 1, 42, 0x7fff_ffff] {
        assert_eq!(
            master
                .derive_hardened_node(&[PURPOSE_BITAGILE_HARDENED, unhardened])
                .unwrap_err(),
            AgileWalletError::UnhardenedDerivationForbidden
        );
        assert_eq!(
            derive_address_bundle(
                &master,
                AgileNetwork::Mainnet,
                unhardened,
                KeyRole::ExternalReceive,
                HARDENED_BIT,
            )
            .unwrap_err(),
            AgileWalletError::UnhardenedDerivationForbidden
        );
        assert_eq!(
            derive_address_bundle(
                &master,
                AgileNetwork::Mainnet,
                HARDENED_BIT,
                KeyRole::ExternalReceive,
                unhardened,
            )
            .unwrap_err(),
            AgileWalletError::UnhardenedDerivationForbidden
        );
    }

    // Reserved suite_family' = 3' must fail in v1 (ADR 0001).
    assert_eq!(
        AgileDerivationPath::from_hardened_components(
            PURPOSE_BITAGILE_HARDENED,
            HARDENED_BIT,
            HARDENED_BIT,
            3 | HARDENED_BIT,
            HARDENED_BIT,
            HARDENED_BIT,
        ),
        Err(AgileWalletError::ReservedSuiteFamily(3))
    );

    // Reserved leaf version 0xc6 must fail in P2MR leaf construction.
    assert_eq!(
        AgileLeaf::from_pk_commitment(
            LEAF_VERSION_RESERVED_STARK,
            0x01,
            HardnessAssumption::SymmetricHashOnly,
            &[0x11; 32],
            1_000,
        ),
        Err(AgileWalletError::UnsupportedLeafVersion(0xc6))
    );
}

#[test]
fn enforces_orthogonality_and_rejects_single_leaf_or_same_assumption_trees() {
    let master = MasterExtendedSeed::from_mnemonic(TEST_MNEMONIC_24, "").unwrap();

    let p0 = AgileDerivationPath::new(
        AgileNetwork::Mainnet,
        0,
        SuiteFamily::StructuredLattice,
        KeyRole::ExternalReceive,
        0,
    )
    .unwrap();
    let p1 = AgileDerivationPath::new(
        AgileNetwork::Mainnet,
        0,
        SuiteFamily::StructuredLattice,
        KeyRole::ExternalReceive,
        1,
    )
    .unwrap();

    let kp0 = MlDsa44Suite
        .derive_keypair_from_entropy(&master.derive_leaf_entropy(&p0).unwrap())
        .unwrap();
    let kp1 = MlDsa44Suite
        .derive_keypair_from_entropy(&master.derive_leaf_entropy(&p1).unwrap())
        .unwrap();

    let leaf0 = AgileLeaf::from_suite_public_key(&MlDsa44Suite, &kp0.public_key).unwrap();
    let leaf1 = AgileLeaf::from_suite_public_key(&MlDsa44Suite, &kp1.public_key).unwrap();

    // 1. Single-leaf tree (depth m = 0) is rejected.
    let single_res = P2mrTreeBuilder::new()
        .add_leaf(leaf0.clone())
        .unwrap()
        .build();
    assert_eq!(single_res, Err(AgileWalletError::InsufficientOrthogonality));

    // 2. Two distinct ML-DSA-44 leaves sharing StructuredLattice assumption are rejected.
    let same_family_res = P2mrTreeBuilder::new()
        .add_leaf(leaf0)
        .unwrap()
        .add_leaf(leaf1)
        .unwrap()
        .build();
    assert_eq!(
        same_family_res,
        Err(AgileWalletError::InsufficientOrthogonality)
    );
}

#[test]
fn canonical_three_leaf_spends_and_bitflip_malleability_negatives() {
    let master = MasterExtendedSeed::from_mnemonic(TEST_MNEMONIC_24, "").unwrap();
    let account_h = harden_index(0).unwrap();
    let addr_h = harden_index(0).unwrap();

    let bundle = derive_address_bundle(
        &master,
        AgileNetwork::Mainnet,
        account_h,
        KeyRole::ExternalReceive,
        addr_h,
    )
    .unwrap();
    assert_eq!(format!("{bundle:?}"), "<REDACTED>");
    assert!(bundle.address.starts_with("bc1z"));

    let regtest_addr = bundle.tree.to_address(AgileNetwork::Regtest).unwrap();
    assert!(regtest_addr.starts_with("bcrt1z"));
    let signet_addr = bundle.tree.to_address(AgileNetwork::Signet).unwrap();
    assert!(signet_addr.starts_with("tb1z"));

    let root = *bundle.tree.merkle_root();
    assert_eq!(
        decode_p2mr_address(&bundle.address, AgileNetwork::Mainnet).unwrap(),
        root
    );
    assert_eq!(
        decode_p2mr_address(&regtest_addr, AgileNetwork::Regtest).unwrap(),
        root
    );
    assert_eq!(
        decode_p2mr_script_pubkey(&bundle.tree.script_pubkey()).unwrap(),
        root
    );

    let sighash = [0x5a; 32];
    let ctx = SignContext::stateless(sighash);

    // 1. Spend via depth-1 0xc0 Schnorr leaf (33 B control block, 10 VCU).
    let l_c0 = bundle
        .tree
        .find_leaf(LEAF_VERSION_CLASSICAL, SchnorrSecp256k1Suite::ALG_TAG)
        .unwrap();
    assert_eq!(l_c0.control_block.depth(), 1);
    let cb_c0 = l_c0.control_block.to_bytes();
    assert_eq!(cb_c0.len(), 33);
    assert_eq!(cb_c0[0], LEAF_VERSION_CLASSICAL | 0x01);

    let sig_c0 = SchnorrSecp256k1Suite
        .sign(&bundle.schnorr.secret_key, &ctx)
        .unwrap();
    let vcu_c0 = verify_p2mr_spend(&root, &sighash, &[&sig_c0, &l_c0.leaf.script, &cb_c0]).unwrap();
    assert_eq!(vcu_c0, 10);

    // 2. Spend via depth-2 0xc2 ML-DSA-44 leaf (65 B control block, 15 VCU).
    let l_c2 = bundle
        .tree
        .find_leaf(LEAF_VERSION_LATTICE, MlDsa44Suite::ALG_TAG)
        .unwrap();
    assert_eq!(l_c2.control_block.depth(), 2);
    let cb_c2 = l_c2.control_block.to_bytes();
    assert_eq!(cb_c2.len(), 65);
    assert_eq!(cb_c2[0], LEAF_VERSION_LATTICE | 0x01);

    let sig_c2 = MlDsa44Suite.sign(&bundle.mldsa44.secret_key, &ctx).unwrap();
    let vcu_c2 = verify_p2mr_spend(
        &root,
        &sighash,
        &[
            &sig_c2,
            &bundle.mldsa44.public_key,
            &l_c2.leaf.script,
            &cb_c2,
        ],
    )
    .unwrap();
    assert_eq!(vcu_c2, 15);

    // 3. Spend via depth-2 0xc4 SLH-DSA-SHA2-128s leaf (65 B control block, 60 VCU).
    let l_c4 = bundle
        .tree
        .find_leaf(LEAF_VERSION_HASH, SlhDsaSha2_128sSuite::ALG_TAG)
        .unwrap();
    assert_eq!(l_c4.control_block.depth(), 2);
    let cb_c4 = l_c4.control_block.to_bytes();
    assert_eq!(cb_c4.len(), 65);
    assert_eq!(cb_c4[0], LEAF_VERSION_HASH | 0x01);

    let sig_c4 = SlhDsaSha2_128sSuite
        .sign(&bundle.slhdsa_sha2_128s.secret_key, &ctx)
        .unwrap();
    let vcu_c4 = verify_p2mr_spend(
        &root,
        &sighash,
        &[
            &sig_c4,
            &bundle.slhdsa_sha2_128s.public_key,
            &l_c4.leaf.script,
            &cb_c4,
        ],
    )
    .unwrap();
    assert_eq!(vcu_c4, 60);

    // 4. Negative: clearing BIP-360 parity bit (c[0] & 0x01 == 0) must be rejected.
    let mut bad_parity_cb = cb_c2.clone();
    bad_parity_cb[0] &= 0xfe;
    assert!(matches!(
        CompactControlBlock::from_bytes(&bad_parity_cb),
        Err(AgileWalletError::MalformedControlBlock(_))
    ));
    assert!(matches!(
        verify_p2mr_spend(
            &root,
            &sighash,
            &[
                &sig_c2,
                &bundle.mldsa44.public_key,
                &l_c2.leaf.script,
                &bad_parity_cb,
            ],
        ),
        Err(AgileWalletError::MalformedControlBlock(_))
    ));

    // 5. Negative: depth-0 (1-byte) control block must be rejected.
    assert!(matches!(
        CompactControlBlock::from_bytes(&[LEAF_VERSION_CLASSICAL | 0x01]),
        Err(AgileWalletError::MalformedControlBlock(_))
    ));

    // 6. Negative: 1-bit flip in control block sibling hash must fail Merkle inclusion.
    let mut bad_sibling_cb = cb_c2.clone();
    bad_sibling_cb[10] ^= 0x01;
    assert_eq!(
        verify_p2mr_spend(
            &root,
            &sighash,
            &[
                &sig_c2,
                &bundle.mldsa44.public_key,
                &l_c2.leaf.script,
                &bad_sibling_cb,
            ],
        ),
        Err(AgileWalletError::MerkleRootMismatch)
    );

    // 7. Negative: 1-bit flip in leaf_script must fail Merkle inclusion.
    let mut bad_script = l_c2.leaf.script.clone();
    bad_script[5] ^= 0x01;
    assert_eq!(
        verify_p2mr_spend(
            &root,
            &sighash,
            &[&sig_c2, &bundle.mldsa44.public_key, &bad_script, &cb_c2],
        ),
        Err(AgileWalletError::MerkleRootMismatch)
    );

    // 8. Negative: 1-bit flip in raw_pk must fail pk_commitment or pubkey check.
    let mut bad_pk = bundle.mldsa44.public_key.clone();
    bad_pk[0] ^= 0x01;
    assert!(verify_p2mr_spend(
        &root,
        &sighash,
        &[&sig_c2, &bad_pk, &l_c2.leaf.script, &cb_c2],
    )
    .is_err());

    // 9. Negative: 1-bit flip in sig must fail verification.
    let mut bad_sig = sig_c2.clone();
    bad_sig[0] ^= 0x01;
    assert!(verify_p2mr_spend(
        &root,
        &sighash,
        &[
            &bad_sig,
            &bundle.mldsa44.public_key,
            &l_c2.leaf.script,
            &cb_c2
        ],
    )
    .is_err());
}

#[test]
fn thousand_repeated_derivations_are_byte_identical() {
    let account_h = harden_index(0).unwrap();
    let addr_h = harden_index(0).unwrap();

    let baseline_master = MasterExtendedSeed::from_mnemonic(TEST_MNEMONIC_24, "").unwrap();
    let baseline = derive_address_bundle(
        &baseline_master,
        AgileNetwork::Mainnet,
        account_h,
        KeyRole::ExternalReceive,
        addr_h,
    )
    .unwrap();
    let baseline_regtest = baseline.tree.to_address(AgileNetwork::Regtest).unwrap();

    for _ in 0..1_000 {
        let master = MasterExtendedSeed::from_mnemonic(TEST_MNEMONIC_24, "").unwrap();
        let current = derive_address_bundle(
            &master,
            AgileNetwork::Mainnet,
            account_h,
            KeyRole::ExternalReceive,
            addr_h,
        )
        .unwrap();

        assert_eq!(current.schnorr.public_key, baseline.schnorr.public_key);
        assert_eq!(
            current.schnorr.secret_key.as_bytes(),
            baseline.schnorr.secret_key.as_bytes()
        );
        assert_eq!(current.mldsa44.public_key, baseline.mldsa44.public_key);
        assert_eq!(
            current.mldsa44.secret_key.as_bytes(),
            baseline.mldsa44.secret_key.as_bytes()
        );
        assert_eq!(
            current.slhdsa_sha2_128s.public_key,
            baseline.slhdsa_sha2_128s.public_key
        );
        assert_eq!(
            current.slhdsa_sha2_128s.secret_key.as_bytes(),
            baseline.slhdsa_sha2_128s.secret_key.as_bytes()
        );
        assert_eq!(current.tree.merkle_root(), baseline.tree.merkle_root());
        assert_eq!(current.address, baseline.address);
        assert_eq!(
            current.tree.to_address(AgileNetwork::Regtest).unwrap(),
            baseline_regtest
        );
    }
}
