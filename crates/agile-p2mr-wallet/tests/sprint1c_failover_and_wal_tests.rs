use std::fs;
use std::path::PathBuf;

use agile_p2mr_wallet::{
    derive_address_bundle, harden_index, verify_agile_transaction, AgileNetwork, AgileTxInput,
    AgileWalletError, AtomicCounterStore, DeviceSlotConfig, FailoverSelector, KeyRole,
    MasterExtendedSeed, StatefulOrFallbackOutcome, StorageAuthKey, SuiteHealthPolicy,
    TxOutputScript, LEAF_VERSION_CLASSICAL, LEAF_VERSION_HASH, LEAF_VERSION_LATTICE, MAX_BLOCK_VCU,
};
use agile_primitives::{
    AgileCryptoSuite, MlDsa44Suite, SchnorrSecp256k1Suite, SlhDsaSha2_128sSuite,
    SuiteLifecycleState,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const TEST_MNEMONIC_24: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon abandon abandon art";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LeafVector {
    leaf_version_hex: String,
    alg_tag_hex: String,
    depth: usize,
    script_hex: String,
    leaf_hash_hex: String,
    control_block_hex: String,
    pk_commitment_hex: String,
    public_key_len: usize,
    public_key_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EpochVector {
    epoch: u32,
    description: String,
    selected_suite_hex: String,
    selected_alg_tag_hex: String,
    control_block_bytes: usize,
    vcu_cost: u32,
    s1_drain_enforced: bool,
    witness_elements: usize,
    witness_total_bytes: usize,
    witness_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Sprint1GoldenVectors {
    schema_version: u32,
    spec_version: String,
    derivation_template: String,
    regtest_merkle_root_hex: String,
    regtest_script_pubkey_hex: String,
    regtest_bech32m_address: String,
    mainnet_merkle_root_hex: String,
    mainnet_bech32m_address: String,
    sighash_hex: String,
    regtest_leaves: Vec<LeafVector>,
    crisis_epochs: Vec<EpochVector>,
}

fn hash_witness_stack(stack: &[Vec<u8>]) -> String {
    let mut hasher = Sha256::new();
    hasher.update((stack.len() as u32).to_be_bytes());
    for elem in stack {
        hasher.update((elem.len() as u32).to_be_bytes());
        hasher.update(elem);
    }
    hex::encode(hasher.finalize())
}

fn workspace_vector_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/sprint1_p2mr_vectors.json")
}

#[test]
fn counter_wal_durability_and_rollback_tamper_truncation_stateless_fallback() {
    let master = MasterExtendedSeed::from_mnemonic(TEST_MNEMONIC_24, "").unwrap();
    let bundle = derive_address_bundle(
        &master,
        AgileNetwork::Regtest,
        harden_index(0).unwrap(),
        KeyRole::ExternalReceive,
        harden_index(0).unwrap(),
    )
    .unwrap();

    // Device slot bounds validation (> 1023 must fail).
    assert!(matches!(
        DeviceSlotConfig::new(1024, [0x11; 16]),
        Err(AgileWalletError::CounterPersistenceFailure(_))
    ));

    let dir = tempfile::tempdir().unwrap();
    let wal_path = dir.path().join("counter_state.json");
    let config = DeviceSlotConfig::new(7, [0xA5; 16]).unwrap();
    let auth_key = StorageAuthKey::new([0x3C; 32]);
    assert_eq!(format!("{auth_key:?}"), "<REDACTED>");

    let mut store = AtomicCounterStore::open_or_init(&wal_path, config, auth_key.clone()).unwrap();
    assert!(format!("{store:?}").contains("<REDACTED>"));

    let sighash = [0x77; 32];
    let policy = SuiteHealthPolicy::all_active_s0();
    let outputs = vec![TxOutputScript::p2mr_from_root(bundle.tree.merkle_root())];
    let key_id = SlhDsaSha2_128sSuite
        .pk_commitment(&bundle.slhdsa_sha2_128s.public_key)
        .unwrap();

    // 1. Two valid stateful spends advance counter monotonically: 0 -> 1, 1 -> 2.
    let out0 = FailoverSelector::sign_stateful_with_stateless_fallback(
        &bundle, &sighash, &outputs, &policy, &mut store,
    )
    .unwrap();
    match out0 {
        StatefulOrFallbackOutcome::StatefulMockSigned {
            allocated_counter,
            mock_signature,
        } => {
            assert_eq!(allocated_counter, 0);
            assert_eq!(mock_signature.len(), 64);
        }
        other => panic!("expected StatefulMockSigned(0), got {other:?}"),
    }
    assert_eq!(store.next_counter(&key_id), Some(1));

    // Save a byte-exact snapshot at next_counter = 1 to simulate a stale backup restore later!
    let stale_snapshot_at_1 = fs::read(&wal_path).unwrap();

    let out1 = FailoverSelector::sign_stateful_with_stateless_fallback(
        &bundle, &sighash, &outputs, &policy, &mut store,
    )
    .unwrap();
    assert!(matches!(
        out1,
        StatefulOrFallbackOutcome::StatefulMockSigned {
            allocated_counter: 1,
            ..
        }
    ));
    assert_eq!(store.next_counter(&key_id), Some(2));

    // 2. Attack A: Stale-snapshot rollback (restoring valid MAC-signed file from counter=1 when memory/history is at 2).
    fs::write(&wal_path, &stale_snapshot_at_1).unwrap();

    // Direct advance_and_lock check on a cloned test store or via router:
    // Verify router catches CounterRollbackDetected, taints the key, and produces a valid P2MR stateless 0xc4 witness!
    let fallback_out = FailoverSelector::sign_stateful_with_stateless_fallback(
        &bundle, &sighash, &outputs, &policy, &mut store,
    )
    .unwrap();
    let pkg = match fallback_out {
        StatefulOrFallbackOutcome::StatelessSlhDsaFallback(pkg) => pkg,
        other => panic!("expected StatelessSlhDsaFallback after rollback, got {other:?}"),
    };
    assert!(store.is_tainted(&key_id));
    assert_eq!(
        pkg.selected.compiled_leaf.leaf.leaf_version,
        LEAF_VERSION_HASH
    );
    assert_eq!(pkg.selected.vcu_cost, 60);

    // Verify the fallback witness is 100% valid on-chain against the unchanged bcrt1z... Merkle root!
    let tx_report = verify_agile_transaction(
        &[AgileTxInput {
            expected_merkle_root: *bundle.tree.merkle_root(),
            sighash,
            witness_stack: pkg.witness_stack,
        }],
        &outputs,
        &policy,
    )
    .unwrap();
    assert_eq!(tx_report.total_vcu, 60);

    // Reopening from disk must preserve the permanent taint!
    let mut reopened =
        AtomicCounterStore::open_or_init(&wal_path, config, auth_key.clone()).unwrap();
    assert!(reopened.is_tainted(&key_id));
    assert_eq!(
        reopened.advance_and_lock(&key_id),
        Err(AgileWalletError::CounterRollbackDetected)
    );

    // 3. Attack B: File truncation / corruption on a second WAL store.
    let wal_trunc = dir.path().join("counter_trunc.json");
    let mut store_trunc =
        AtomicCounterStore::open_or_init(&wal_trunc, config, auth_key.clone()).unwrap();
    let lease = store_trunc.advance_and_lock(&key_id).unwrap();
    assert_eq!(lease.allocated_counter(), 0);

    // Truncate the state file mid-JSON.
    fs::write(&wal_trunc, b"{\"schema_version\":1").unwrap();
    assert_eq!(
        store_trunc.advance_and_lock(&key_id),
        Err(AgileWalletError::CounterRollbackDetected)
    );
    assert!(store_trunc.is_tainted(&key_id));

    // 4. Attack C: MAC / generation_uuid tamper on a third WAL store.
    let wal_mac = dir.path().join("counter_mac.json");
    let mut store_mac =
        AtomicCounterStore::open_or_init(&wal_mac, config, auth_key.clone()).unwrap();
    let _ = store_mac.advance_and_lock(&key_id).unwrap();

    // Reopen with a different generation_uuid (simulating copied state across devices/generations).
    let wrong_gen_cfg = DeviceSlotConfig::new(7, [0xFE; 16]).unwrap();
    let mut store_wrong_gen =
        AtomicCounterStore::open_or_init(&wal_mac, wrong_gen_cfg, auth_key).unwrap();
    let fallback_gen = FailoverSelector::sign_stateful_with_stateless_fallback(
        &bundle,
        &sighash,
        &outputs,
        &policy,
        &mut store_wrong_gen,
    )
    .unwrap();
    assert!(matches!(
        fallback_gen,
        StatefulOrFallbackOutcome::StatelessSlhDsaFallback(_)
    ));
    assert!(store_wrong_gen.is_tainted(&key_id));
}

#[test]
fn four_epoch_crisis_failover_and_golden_vectors() {
    let master = MasterExtendedSeed::from_mnemonic(TEST_MNEMONIC_24, "").unwrap();
    let account_h = harden_index(0).unwrap();
    let addr0_h = harden_index(0).unwrap();
    let rescue_addr_h = harden_index(1).unwrap();

    let regtest_bundle = derive_address_bundle(
        &master,
        AgileNetwork::Regtest,
        account_h,
        KeyRole::ExternalReceive,
        addr0_h,
    )
    .unwrap();
    let mainnet_bundle = derive_address_bundle(
        &master,
        AgileNetwork::Mainnet,
        account_h,
        KeyRole::ExternalReceive,
        addr0_h,
    )
    .unwrap();

    assert!(regtest_bundle.address.starts_with("bcrt1z"));
    assert!(mainnet_bundle.address.starts_with("bc1z"));

    // All four crisis epochs spend from this EXACT SAME initial P2MR Merkle root & bcrt1z... address.
    let initial_merkle_root = *regtest_bundle.tree.merkle_root();
    let initial_address = regtest_bundle.address.clone();
    let sighash = [0x42; 32];

    let mut crisis_epochs = Vec::new();

    // =========================================================================
    // Epoch 1: All suites ActiveS0 -> picks depth-1 0xc0 Schnorr (33 B CB, 10 VCU).
    // =========================================================================
    let policy_e1 = SuiteHealthPolicy::all_active_s0();
    let legacy_out = vec![TxOutputScript::legacy_p2wpkh(&[0x11; 20])];
    let pkg_e1 =
        FailoverSelector::build_spend_package(&regtest_bundle, &sighash, &legacy_out, &policy_e1)
            .unwrap();
    assert_eq!(
        pkg_e1.selected.compiled_leaf.leaf.leaf_version,
        LEAF_VERSION_CLASSICAL
    );
    assert_eq!(
        pkg_e1.selected.compiled_leaf.control_block.to_bytes().len(),
        33
    );
    assert_eq!(pkg_e1.selected.vcu_cost, 10);

    let rep_e1 = verify_agile_transaction(
        &[AgileTxInput {
            expected_merkle_root: initial_merkle_root,
            sighash,
            witness_stack: pkg_e1.witness_stack.clone(),
        }],
        &legacy_out,
        &policy_e1,
    )
    .unwrap();
    assert_eq!(rep_e1.total_vcu, 10);
    assert!(!rep_e1.s1_drain_enforced);

    crisis_epochs.push(EpochVector {
        epoch: 1,
        description: "All S0: automatic depth-1 0xc0 Schnorr selection".to_string(),
        selected_suite_hex: "0xc0".to_string(),
        selected_alg_tag_hex: "0x00".to_string(),
        control_block_bytes: 33,
        vcu_cost: rep_e1.total_vcu,
        s1_drain_enforced: rep_e1.s1_drain_enforced,
        witness_elements: pkg_e1.witness_stack.len(),
        witness_total_bytes: pkg_e1.witness_stack.iter().map(Vec::len).sum(),
        witness_sha256: hash_witness_stack(&pkg_e1.witness_stack),
    });

    // =========================================================================
    // Epoch 2: 0xc0 degraded to IsolatedS1 (0xc0-forced / isolated spend):
    // - Legacy P2WPKH change MUST fail with InvalidS1DrainOutput.
    // - Draining to a fresh self-healing upgraded P2MR output MUST succeed.
    // =========================================================================
    let mut policy_e2_forced = SuiteHealthPolicy::all_active_s0();
    policy_e2_forced.set_state(LEAF_VERSION_CLASSICAL, SuiteLifecycleState::IsolatedS1);
    // Simulate a UTXO/policy where only 0xc0 is usable so FailoverSelector is forced onto 0xc0 (S1).
    let mut policy_only_c0_s1 = policy_e2_forced.clone();
    policy_only_c0_s1.set_state(LEAF_VERSION_LATTICE, SuiteLifecycleState::DisabledS2);
    policy_only_c0_s1.set_state(LEAF_VERSION_HASH, SuiteLifecycleState::DisabledS2);

    // Paying legacy P2WPKH is blocked by both FailoverSelector and consensus verifier!
    assert_eq!(
        FailoverSelector::build_spend_package(
            &regtest_bundle,
            &sighash,
            &legacy_out,
            &policy_only_c0_s1,
        ),
        Err(AgileWalletError::InvalidS1DrainOutput)
    );
    assert_eq!(
        verify_agile_transaction(
            &[AgileTxInput {
                expected_merkle_root: initial_merkle_root,
                sighash,
                witness_stack: pkg_e1.witness_stack.clone(),
            }],
            &legacy_out,
            &policy_e2_forced,
        ),
        Err(AgileWalletError::InvalidS1DrainOutput)
    );

    // Build a fresh upgraded self-healing P2MR destination (omitting 0xc0 S1, keeping 0xc2 + 0xc4).
    let rescue_bundle = derive_address_bundle(
        &master,
        AgileNetwork::Regtest,
        account_h,
        KeyRole::EmergencyRescue,
        rescue_addr_h,
    )
    .unwrap();
    let upgraded_tree =
        FailoverSelector::build_self_healing_change_tree(&rescue_bundle, &policy_e2_forced)
            .unwrap();
    assert_eq!(upgraded_tree.leaves().len(), 2);

    let valid_s1_outputs = vec![
        TxOutputScript::p2mr_from_root(upgraded_tree.merkle_root()),
        TxOutputScript::op_return(b"S1-DRAIN"),
    ];
    let pkg_e2 = FailoverSelector::build_spend_package(
        &regtest_bundle,
        &sighash,
        &valid_s1_outputs,
        &policy_only_c0_s1,
    )
    .unwrap();
    assert!(pkg_e2.selected.s1_drain_requirement.is_some());

    let rep_e2 = verify_agile_transaction(
        &[AgileTxInput {
            expected_merkle_root: initial_merkle_root,
            sighash,
            witness_stack: pkg_e2.witness_stack.clone(),
        }],
        &valid_s1_outputs,
        &policy_e2_forced,
    )
    .unwrap();
    assert_eq!(rep_e2.total_vcu, 10);
    assert!(rep_e2.s1_drain_enforced);

    crisis_epochs.push(EpochVector {
        epoch: 2,
        description: "0xc0 IsolatedS1: blocks legacy P2WPKH and drains to upgraded P2MR"
            .to_string(),
        selected_suite_hex: "0xc0".to_string(),
        selected_alg_tag_hex: "0x00".to_string(),
        control_block_bytes: 33,
        vcu_cost: rep_e2.total_vcu,
        s1_drain_enforced: rep_e2.s1_drain_enforced,
        witness_elements: pkg_e2.witness_stack.len(),
        witness_total_bytes: pkg_e2.witness_stack.iter().map(Vec::len).sum(),
        witness_sha256: hash_witness_stack(&pkg_e2.witness_stack),
    });

    // =========================================================================
    // Epoch 3: 0xc0 tripped to DisabledS2 -> switches to depth-2 0xc2 ML-DSA-44
    // (65 B control block, 15 VCU) on the exact same bcrt1z... address.
    // =========================================================================
    let mut policy_e3 = SuiteHealthPolicy::all_active_s0();
    policy_e3.set_state(LEAF_VERSION_CLASSICAL, SuiteLifecycleState::DisabledS2);

    // Attempting to broadcast the old 0xc0 witness fails immediately with SuiteDisabled(0xc0).
    assert_eq!(
        verify_agile_transaction(
            &[AgileTxInput {
                expected_merkle_root: initial_merkle_root,
                sighash,
                witness_stack: pkg_e1.witness_stack.clone(),
            }],
            &valid_s1_outputs,
            &policy_e3,
        ),
        Err(AgileWalletError::SuiteDisabled(LEAF_VERSION_CLASSICAL))
    );

    let pkg_e3 = FailoverSelector::build_spend_package(
        &regtest_bundle,
        &sighash,
        &valid_s1_outputs,
        &policy_e3,
    )
    .unwrap();
    assert_eq!(regtest_bundle.address, initial_address);
    assert_eq!(
        pkg_e3.selected.compiled_leaf.leaf.leaf_version,
        LEAF_VERSION_LATTICE
    );
    assert_eq!(
        pkg_e3.selected.compiled_leaf.control_block.to_bytes().len(),
        65
    );
    assert_eq!(pkg_e3.selected.vcu_cost, 15);

    let rep_e3 = verify_agile_transaction(
        &[AgileTxInput {
            expected_merkle_root: initial_merkle_root,
            sighash,
            witness_stack: pkg_e3.witness_stack.clone(),
        }],
        &valid_s1_outputs,
        &policy_e3,
    )
    .unwrap();
    assert_eq!(rep_e3.total_vcu, 15);
    assert!(!rep_e3.s1_drain_enforced);

    crisis_epochs.push(EpochVector {
        epoch: 3,
        description: "0xc0 DisabledS2: zero-address-change failover to depth-2 0xc2 ML-DSA-44"
            .to_string(),
        selected_suite_hex: "0xc2".to_string(),
        selected_alg_tag_hex: "0x03".to_string(),
        control_block_bytes: 65,
        vcu_cost: rep_e3.total_vcu,
        s1_drain_enforced: rep_e3.s1_drain_enforced,
        witness_elements: pkg_e3.witness_stack.len(),
        witness_total_bytes: pkg_e3.witness_stack.iter().map(Vec::len).sum(),
        witness_sha256: hash_witness_stack(&pkg_e3.witness_stack),
    });

    // =========================================================================
    // Epoch 4: 0xc2 ALSO tripped to DisabledS2 -> switches to depth-2 0xc4
    // SLH-DSA-SHA2-128s (65 B control block, 60 VCU) on the exact same bcrt1z... address.
    // =========================================================================
    let mut policy_e4 = policy_e3.clone();
    policy_e4.set_state(LEAF_VERSION_LATTICE, SuiteLifecycleState::DisabledS2);

    assert_eq!(
        verify_agile_transaction(
            &[AgileTxInput {
                expected_merkle_root: initial_merkle_root,
                sighash,
                witness_stack: pkg_e3.witness_stack.clone(),
            }],
            &valid_s1_outputs,
            &policy_e4,
        ),
        Err(AgileWalletError::SuiteDisabled(LEAF_VERSION_LATTICE))
    );

    let pkg_e4 = FailoverSelector::build_spend_package(
        &regtest_bundle,
        &sighash,
        &valid_s1_outputs,
        &policy_e4,
    )
    .unwrap();
    assert_eq!(regtest_bundle.address, initial_address);
    assert_eq!(
        pkg_e4.selected.compiled_leaf.leaf.leaf_version,
        LEAF_VERSION_HASH
    );
    assert_eq!(
        pkg_e4.selected.compiled_leaf.control_block.to_bytes().len(),
        65
    );
    assert_eq!(pkg_e4.selected.vcu_cost, 60);

    let rep_e4 = verify_agile_transaction(
        &[AgileTxInput {
            expected_merkle_root: initial_merkle_root,
            sighash,
            witness_stack: pkg_e4.witness_stack.clone(),
        }],
        &valid_s1_outputs,
        &policy_e4,
    )
    .unwrap();
    assert_eq!(rep_e4.total_vcu, 60);

    crisis_epochs.push(EpochVector {
        epoch: 4,
        description:
            "0xc0 + 0xc2 DisabledS2: zero-address-change failover to depth-2 0xc4 SLH-DSA-SHA2-128s"
                .to_string(),
        selected_suite_hex: "0xc4".to_string(),
        selected_alg_tag_hex: "0x12".to_string(),
        control_block_bytes: 65,
        vcu_cost: rep_e4.total_vcu,
        s1_drain_enforced: rep_e4.s1_drain_enforced,
        witness_elements: pkg_e4.witness_stack.len(),
        witness_total_bytes: pkg_e4.witness_stack.iter().map(Vec::len).sum(),
        witness_sha256: hash_witness_stack(&pkg_e4.witness_stack),
    });

    // Check VCU DoS ceiling enforcement (> 80,000 VCU must be rejected before signature math).
    let single_e4_input = AgileTxInput {
        expected_merkle_root: initial_merkle_root,
        sighash,
        witness_stack: pkg_e4.witness_stack.clone(),
    };
    // 1,334 inputs * 60 VCU = 80,040 VCU > 80,000 MAX_BLOCK_VCU.
    let oversized_inputs = vec![single_e4_input; 1_334];
    assert_eq!(
        verify_agile_transaction(&oversized_inputs, &valid_s1_outputs, &policy_e4),
        Err(AgileWalletError::VcuBudgetExceeded {
            total_vcu: 1_334 * 60,
            max_vcu: MAX_BLOCK_VCU,
        })
    );

    // =========================================================================
    // Deterministic Sprint 1 Golden Vector Export & Reproducibility Check
    // =========================================================================
    let mut regtest_leaves = Vec::new();
    for entry in regtest_bundle.tree.leaves() {
        let (pk_commit, pk_bytes) = match entry.leaf.leaf_version {
            LEAF_VERSION_CLASSICAL => (
                SchnorrSecp256k1Suite
                    .pk_commitment(&regtest_bundle.schnorr.public_key)
                    .unwrap(),
                regtest_bundle.schnorr.public_key.as_slice(),
            ),
            LEAF_VERSION_LATTICE => (
                MlDsa44Suite
                    .pk_commitment(&regtest_bundle.mldsa44.public_key)
                    .unwrap(),
                regtest_bundle.mldsa44.public_key.as_slice(),
            ),
            LEAF_VERSION_HASH => (
                SlhDsaSha2_128sSuite
                    .pk_commitment(&regtest_bundle.slhdsa_sha2_128s.public_key)
                    .unwrap(),
                regtest_bundle.slhdsa_sha2_128s.public_key.as_slice(),
            ),
            other => panic!("unexpected leaf version {other:#04x}"),
        };
        regtest_leaves.push(LeafVector {
            leaf_version_hex: format!("{:#04x}", entry.leaf.leaf_version),
            alg_tag_hex: format!("{:#04x}", entry.leaf.alg_tag),
            depth: entry.control_block.depth(),
            script_hex: hex::encode(&entry.leaf.script),
            leaf_hash_hex: hex::encode(entry.leaf.leaf_hash),
            control_block_hex: hex::encode(entry.control_block.to_bytes()),
            pk_commitment_hex: hex::encode(pk_commit),
            public_key_len: pk_bytes.len(),
            public_key_sha256: hex::encode(Sha256::digest(pk_bytes)),
        });
    }

    let computed_vectors = Sprint1GoldenVectors {
        schema_version: 1,
        spec_version: "0.3.0".to_string(),
        derivation_template: "m/360'/coin_type'/0'/suite_family'/0'/0'".to_string(),
        regtest_merkle_root_hex: hex::encode(initial_merkle_root),
        regtest_script_pubkey_hex: hex::encode(regtest_bundle.tree.script_pubkey()),
        regtest_bech32m_address: initial_address,
        mainnet_merkle_root_hex: hex::encode(mainnet_bundle.tree.merkle_root()),
        mainnet_bech32m_address: mainnet_bundle.address,
        sighash_hex: hex::encode(sighash),
        regtest_leaves,
        crisis_epochs,
    };

    let vec_path = workspace_vector_path();
    if !vec_path.exists() || std::env::var("BITAGILE_WRITE_VECTORS").as_deref() == Ok("1") {
        if let Some(parent) = vec_path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let serialized = serde_json::to_string_pretty(&computed_vectors).unwrap() + "\n";
        fs::write(&vec_path, serialized).unwrap();
    }

    let on_disk_raw = fs::read_to_string(&vec_path).expect("read sprint1_p2mr_vectors.json");
    let on_disk_vectors: Sprint1GoldenVectors =
        serde_json::from_str(&on_disk_raw).expect("parse sprint1_p2mr_vectors.json");
    assert_eq!(
        computed_vectors, on_disk_vectors,
        "computed Sprint 1 golden vectors must match committed tests/vectors/sprint1_p2mr_vectors.json"
    );
}
