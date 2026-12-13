#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

//! `bitagile-demo-cli`: deterministic Signet/Regtest Witness v2 `P2MR` transaction builder,
//! three-break chaos failover driver, WAL counter rollback simulator, and integer-only
//! signature verification microbenchmark tool for Sprint 4′ (`tests/sim_algo_compromise.py`).
//!
//! Security & hygiene guarantees (`.trellis/spec/backend/database-guidelines.md`):
//! - Never writes mnemonics, 64-byte seeds, or derived secret keys to stdout, stderr, or disk.
//! - Uses 100% integer arithmetic (`#![deny(clippy::float_arithmetic)]`), reporting nanosecond
//!   verification latencies and exact SegWit `WU` / `vB` / `VCU` counts.

use std::env;
use std::fs;
use std::process;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use agile_p2mr_wallet::{
    derive_address_bundle, encode_compact_size, encode_p2mr_address, encode_p2mr_script_pubkey,
    mnemonic_to_bip39_seed, tapbranch_hash, tapleaf_hash, verify_agile_transaction,
    verify_p2mr_spend, AddressKeyBundle, AgileLeaf, AgileNetwork, AgileTxInput, AgileWalletError,
    AtomicCounterStore, CompactControlBlock, DeviceSlotConfig, FailoverSelector, KeyRole,
    MasterExtendedSeed, OutputScriptKind, StatefulOrFallbackOutcome, StorageAuthKey,
    SuiteHealthPolicy, TxOutputScript, HARDENED_BIT, LEAF_VERSION_CLASSICAL, LEAF_VERSION_HASH,
    LEAF_VERSION_LATTICE, MAX_BLOCK_VCU, MAX_WITNESS_ELEMENT_BYTES, OP_CHECKAGILESIG,
    OP_PUSHBYTES_1, OP_PUSHBYTES_32,
};
use agile_primitives::{
    AgileCryptoSuite, MlDsa44Suite, SchnorrSecp256k1Suite, SignContext, SlhDsaSha2_128sSuite,
    SuiteLifecycleState,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

const DEFAULT_DEMO_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

const LEAF_LATTICE_BIP441_COMPAT: u8 = 0xc8;
const LEAF_HASH_BIP441_COMPAT: u8 = 0xca;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeafProfileMode {
    DefaultSpec01,
    Bip441Compat,
}

impl LeafProfileMode {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "default" => Ok(Self::DefaultSpec01),
            "bip441compat" => Ok(Self::Bip441Compat),
            other => Err(format!(
                "unknown --leaf-profile '{other}' (expected default|bip441compat)"
            )),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::DefaultSpec01 => "default",
            Self::Bip441Compat => "bip441compat",
        }
    }

    const fn lattice_lv(self) -> u8 {
        match self {
            Self::DefaultSpec01 => LEAF_VERSION_LATTICE,
            Self::Bip441Compat => LEAF_LATTICE_BIP441_COMPAT,
        }
    }

    const fn hash_lv(self) -> u8 {
        match self {
            Self::DefaultSpec01 => LEAF_VERSION_HASH,
            Self::Bip441Compat => LEAF_HASH_BIP441_COMPAT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DestKind {
    UpgradedP2mr,
    SelfHealingP2mr,
    LegacyP2wpkh,
    LegacyP2tr,
    OpReturnOnly,
}

impl DestKind {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "p2mr" => Ok(Self::UpgradedP2mr),
            "self-healing-p2mr" => Ok(Self::SelfHealingP2mr),
            "p2wpkh" => Ok(Self::LegacyP2wpkh),
            "p2tr" => Ok(Self::LegacyP2tr),
            "op-return-only" => Ok(Self::OpReturnOnly),
            other => Err(format!("unknown --dest-kind '{other}'")),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::UpgradedP2mr => "p2mr",
            Self::SelfHealingP2mr => "self-healing-p2mr",
            Self::LegacyP2wpkh => "p2wpkh",
            Self::LegacyP2tr => "p2tr",
            Self::OpReturnOnly => "op-return-only",
        }
    }
}

fn parse_network(s: &str) -> Result<AgileNetwork, String> {
    match s {
        "signet" => Ok(AgileNetwork::Signet),
        "regtest" => Ok(AgileNetwork::Regtest),
        "testnet" => Ok(AgileNetwork::Testnet),
        "mainnet" => Ok(AgileNetwork::Mainnet),
        other => Err(format!("unknown --network '{other}'")),
    }
}

fn parse_state(s: &str) -> Result<SuiteLifecycleState, String> {
    match s {
        "S0" | "s0" | "active" => Ok(SuiteLifecycleState::ActiveS0),
        "S1" | "s1" | "isolated" => Ok(SuiteLifecycleState::IsolatedS1),
        "S2" | "s2" | "disabled" => Ok(SuiteLifecycleState::DisabledS2),
        other => Err(format!(
            "unknown lifecycle state '{other}' (expected S0|S1|S2)"
        )),
    }
}

const fn state_label(st: SuiteLifecycleState) -> &'static str {
    match st {
        SuiteLifecycleState::ActiveS0 => "S0",
        SuiteLifecycleState::IsolatedS1 => "S1",
        SuiteLifecycleState::DisabledS2 => "S2",
    }
}

fn parse_hex_32(s: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(s).map_err(|e| format!("invalid hex '{s}': {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("expected 32-byte (64-hex) value, got '{s}'"))
}

type ProfileLeafEntry = (u8, u8, Vec<u8>, CompactControlBlock, [u8; 32]);

struct CompiledProfileTree {
    merkle_root: [u8; 32],
    script_pubkey: [u8; 34],
    address: String,
    leaves: Vec<ProfileLeafEntry>,
}

fn build_profile_three_leaf_tree(
    bundle: &AddressKeyBundle,
    network: AgileNetwork,
    profile: LeafProfileMode,
) -> Result<CompiledProfileTree, String> {
    let c0_commit = SchnorrSecp256k1Suite
        .pk_commitment(&bundle.schnorr.public_key)
        .map_err(|e| e.to_string())?;
    let ml_commit = MlDsa44Suite
        .pk_commitment(&bundle.mldsa44.public_key)
        .map_err(|e| e.to_string())?;
    let slh_commit = SlhDsaSha2_128sSuite
        .pk_commitment(&bundle.slhdsa_sha2_128s.public_key)
        .map_err(|e| e.to_string())?;

    if profile == LeafProfileMode::DefaultSpec01 {
        let root = *bundle.tree.merkle_root();
        let spk = bundle.tree.script_pubkey();
        let address = bundle.tree.to_address(network).map_err(|e| e.to_string())?;
        let mut leaves = Vec::with_capacity(bundle.tree.leaves().len());
        for entry in bundle.tree.leaves() {
            let commit = match entry.leaf.leaf_version {
                LEAF_VERSION_CLASSICAL => c0_commit,
                LEAF_VERSION_LATTICE => ml_commit,
                _ => slh_commit,
            };
            leaves.push((
                entry.leaf.leaf_version,
                entry.leaf.alg_tag,
                entry.leaf.script.clone(),
                entry.control_block.clone(),
                commit,
            ));
        }
        return Ok(CompiledProfileTree {
            merkle_root: root,
            script_pubkey: spk,
            address,
            leaves,
        });
    }

    // BIP-441 collision-free (0xc0 depth 1, 0xc8 ML-DSA-44 + 0xca SLH-DSA-SHA2-128s depth 2)
    let c0_leaf =
        AgileLeaf::new_classical_schnorr(&bundle.schnorr.public_key).map_err(|e| e.to_string())?;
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

    let h_c0 = c0_leaf.leaf_hash;
    let h_c8 = tapleaf_hash(LEAF_LATTICE_BIP441_COMPAT, &ml_script);
    let h_ca = tapleaf_hash(LEAF_HASH_BIP441_COMPAT, &slh_script);
    let b1 = tapbranch_hash(&h_c8, &h_ca);
    let root = tapbranch_hash(&h_c0, &b1);

    let cb_c0 =
        CompactControlBlock::new(LEAF_VERSION_CLASSICAL, vec![b1]).map_err(|e| e.to_string())?;
    let cb_c8 = CompactControlBlock::new(LEAF_LATTICE_BIP441_COMPAT, vec![h_ca, h_c0])
        .map_err(|e| e.to_string())?;
    let cb_ca = CompactControlBlock::new(LEAF_HASH_BIP441_COMPAT, vec![h_c8, h_c0])
        .map_err(|e| e.to_string())?;

    let spk = encode_p2mr_script_pubkey(&root);
    let address = encode_p2mr_address(network, &root).map_err(|e| e.to_string())?;

    Ok(CompiledProfileTree {
        merkle_root: root,
        script_pubkey: spk,
        address,
        leaves: vec![
            (
                LEAF_VERSION_CLASSICAL,
                SchnorrSecp256k1Suite::ALG_TAG,
                c0_leaf.script,
                cb_c0,
                c0_commit,
            ),
            (
                LEAF_LATTICE_BIP441_COMPAT,
                MlDsa44Suite::ALG_TAG,
                ml_script,
                cb_c8,
                ml_commit,
            ),
            (
                LEAF_HASH_BIP441_COMPAT,
                SlhDsaSha2_128sSuite::ALG_TAG,
                slh_script,
                cb_ca,
                slh_commit,
            ),
        ],
    })
}

fn append_compact_size(out: &mut Vec<u8>, len: usize) {
    let (buf, n) = encode_compact_size(len);
    out.extend_from_slice(&buf[..n]);
}

/// Serializes a deterministic SegWit transaction (`nVersion = 2`, `nLockTime = 0`)
/// and returns `(raw_tx_bytes, txid_hex, wtxid_hex, non_witness_bytes, witness_bytes, weight_wu, vbytes)`.
fn serialize_segwit_transaction(
    input_witnesses: &[Vec<Vec<u8>>],
    outputs: &[TxOutputScript],
) -> (Vec<u8>, String, String, usize, usize, usize, usize) {
    let mut non_wit = Vec::new();
    non_wit.extend_from_slice(&2i32.to_le_bytes()); // nVersion = 2
    append_compact_size(&mut non_wit, input_witnesses.len());
    for idx in 0..input_witnesses.len() {
        let mut prev_txid = [0x5au8; 32];
        prev_txid[0] = (idx & 0xff) as u8;
        prev_txid[1] = ((idx >> 8) & 0xff) as u8;
        non_wit.extend_from_slice(&prev_txid);
        non_wit.extend_from_slice(&(idx as u32).to_le_bytes());
        non_wit.push(0x00); // empty scriptSig
        non_wit.extend_from_slice(&0xffff_fffdu32.to_le_bytes()); // RBF-enabled sequence
    }
    append_compact_size(&mut non_wit, outputs.len());
    let per_out_sats: u64 = 100_000_000;
    for out in outputs {
        let val = if out.classify() == OutputScriptKind::OpReturn {
            0u64
        } else {
            per_out_sats
        };
        non_wit.extend_from_slice(&val.to_le_bytes());
        append_compact_size(&mut non_wit, out.as_bytes().len());
        non_wit.extend_from_slice(out.as_bytes());
    }
    let locktime_bytes = 0u32.to_le_bytes();

    // Full txid (double-SHA256 of legacy non-witness serialization)
    let mut legacy = non_wit.clone();
    legacy.extend_from_slice(&locktime_bytes);
    let txid_le = Sha256::digest(Sha256::digest(&legacy));
    let mut txid_be = txid_le;
    txid_be.reverse();

    // Full SegWit serialization
    let mut full = Vec::new();
    full.extend_from_slice(&non_wit[..4]); // nVersion
    full.extend_from_slice(&[0x00, 0x01]); // marker + flag
    full.extend_from_slice(&non_wit[4..]); // vin + vout

    let mut wit_payload = Vec::new();
    for stack in input_witnesses {
        append_compact_size(&mut wit_payload, stack.len());
        for item in stack {
            append_compact_size(&mut wit_payload, item.len());
            wit_payload.extend_from_slice(item);
        }
    }
    full.extend_from_slice(&wit_payload);
    full.extend_from_slice(&locktime_bytes);

    let wtxid_le = Sha256::digest(Sha256::digest(&full));
    let mut wtxid_be = wtxid_le;
    wtxid_be.reverse();

    let non_witness_bytes = legacy.len();
    let witness_bytes = 2 + wit_payload.len(); // marker + flag + witness fields
    let weight_wu = non_witness_bytes * 4 + witness_bytes;
    let vbytes = weight_wu.div_ceil(4);

    (
        full,
        hex::encode(txid_be),
        hex::encode(wtxid_be),
        non_witness_bytes,
        witness_bytes,
        weight_wu,
        vbytes,
    )
}

fn build_destination_outputs(
    bundle: &AddressKeyBundle,
    dest_kind: DestKind,
    include_op_return: bool,
    wallet_policy: &SuiteHealthPolicy,
) -> Result<Vec<TxOutputScript>, String> {
    let mut outs = Vec::new();
    match dest_kind {
        DestKind::UpgradedP2mr => {
            outs.push(TxOutputScript::p2mr_from_root(bundle.tree.merkle_root()));
        }
        DestKind::SelfHealingP2mr => {
            // Build upgraded P2MR tree omitting any S1/S2 suites (or fall back to the 2 PQ leaves if only 1 S0 remains)
            let change_root =
                match FailoverSelector::build_self_healing_change_tree(bundle, wallet_policy) {
                    Ok(t) => *t.merkle_root(),
                    Err(_) => *bundle.tree.merkle_root(),
                };
            outs.push(TxOutputScript::p2mr_from_root(&change_root));
        }
        DestKind::LegacyP2wpkh => {
            outs.push(TxOutputScript::legacy_p2wpkh(&[0x77u8; 20]));
        }
        DestKind::LegacyP2tr => {
            outs.push(TxOutputScript::legacy_p2tr(&[0x88u8; 32]));
        }
        DestKind::OpReturnOnly => {
            outs.push(TxOutputScript::op_return(b"bitagile-opret-only"));
        }
    }
    if include_op_return && dest_kind != DestKind::OpReturnOnly {
        outs.push(TxOutputScript::op_return(b"bitagile-epoch-tag"));
    }
    Ok(outs)
}

fn sign_specific_leaf(
    bundle: &AddressKeyBundle,
    tree: &CompiledProfileTree,
    target_lv: u8,
    sighash: &[u8; 32],
) -> Result<(Vec<Vec<u8>>, u8, u32), String> {
    let (_, alg_tag, script, cb, _) = tree
        .leaves
        .iter()
        .find(|(lv, _, _, _, _)| *lv == target_lv)
        .ok_or_else(|| format!("leaf {target_lv:#04x} not present in profile tree"))?;
    let ctx = SignContext::stateless(*sighash);
    let cb_bytes = cb.to_bytes();

    if target_lv == LEAF_VERSION_CLASSICAL {
        let sig = SchnorrSecp256k1Suite
            .sign(&bundle.schnorr.secret_key, &ctx)
            .map_err(|e| e.to_string())?;
        Ok((
            vec![sig, script.clone(), cb_bytes],
            *alg_tag,
            SchnorrSecp256k1Suite::VCU_COST,
        ))
    } else if *alg_tag == MlDsa44Suite::ALG_TAG {
        let sig = MlDsa44Suite
            .sign(&bundle.mldsa44.secret_key, &ctx)
            .map_err(|e| e.to_string())?;
        Ok((
            vec![
                sig,
                bundle.mldsa44.public_key.clone(),
                script.clone(),
                cb_bytes,
            ],
            *alg_tag,
            MlDsa44Suite::VCU_COST,
        ))
    } else {
        let sig = SlhDsaSha2_128sSuite
            .sign(&bundle.slhdsa_sha2_128s.secret_key, &ctx)
            .map_err(|e| e.to_string())?;
        Ok((
            vec![
                sig,
                bundle.slhdsa_sha2_128s.public_key.clone(),
                script.clone(),
                cb_bytes,
            ],
            *alg_tag,
            SlhDsaSha2_128sSuite::VCU_COST,
        ))
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_transaction_consensus(
    merkle_root: &[u8; 32],
    sighash: &[u8; 32],
    input_witnesses: &[Vec<Vec<u8>>],
    outputs: &[TxOutputScript],
    profile: LeafProfileMode,
    st_classical: SuiteLifecycleState,
    st_lattice: SuiteLifecycleState,
    st_hash: SuiteLifecycleState,
    max_vcu: u32,
) -> (bool, &'static str, u32, bool) {
    if profile == LeafProfileMode::DefaultSpec01 && max_vcu == MAX_BLOCK_VCU {
        let mut policy = SuiteHealthPolicy::all_active_s0();
        policy.set_state(LEAF_VERSION_CLASSICAL, st_classical);
        policy.set_state(LEAF_VERSION_LATTICE, st_lattice);
        policy.set_state(LEAF_VERSION_HASH, st_hash);

        let inputs: Vec<AgileTxInput> = input_witnesses
            .iter()
            .map(|w| AgileTxInput {
                expected_merkle_root: *merkle_root,
                sighash: *sighash,
                witness_stack: w.clone(),
            })
            .collect();

        return match verify_agile_transaction(&inputs, outputs, &policy) {
            Ok(rep) => (true, "OK", rep.total_vcu, rep.s1_drain_enforced),
            Err(AgileWalletError::SuiteDisabled(_)) => (false, "SuiteDisabled", 0, false),
            Err(AgileWalletError::InvalidS1DrainOutput) => (false, "InvalidS1DrainOutput", 0, true),
            Err(AgileWalletError::VcuBudgetExceeded { total_vcu, .. }) => {
                (false, "VcuBudgetExceeded", total_vcu, false)
            }
            Err(_) => (false, "VerificationFailed", 0, false),
        };
    }

    // Extended evaluation supporting BIP-441 collision-free (0xc8, 0xca) and custom max_vcu cap:
    let mut has_s1 = false;
    let mut total_vcu: u32 = 0;

    for stack in input_witnesses {
        if stack.len() < 3
            || stack.len() > 4
            || stack.iter().any(|e| e.len() > MAX_WITNESS_ELEMENT_BYTES)
        {
            return (false, "MalformedWitness", 0, false);
        }
        let Some(cb_bytes) = stack.last() else {
            return (false, "MalformedControlBlock", 0, false);
        };
        let Ok(cb) = CompactControlBlock::from_bytes(cb_bytes) else {
            return (false, "MalformedControlBlock", 0, false);
        };

        let (state, vcu) = if cb.leaf_version == LEAF_VERSION_CLASSICAL {
            (st_classical, SchnorrSecp256k1Suite::VCU_COST)
        } else if cb.leaf_version == profile.lattice_lv() {
            (st_lattice, MlDsa44Suite::VCU_COST)
        } else if cb.leaf_version == profile.hash_lv() {
            (st_hash, SlhDsaSha2_128sSuite::VCU_COST)
        } else {
            return (false, "UnsupportedSuite", 0, false);
        };

        if state == SuiteLifecycleState::DisabledS2 {
            return (false, "SuiteDisabled", 0, false);
        }
        if state == SuiteLifecycleState::IsolatedS1 {
            has_s1 = true;
        }

        let script = &stack[stack.len() - 2];
        if cb.verify_inclusion(script, merkle_root).is_err() {
            return (false, "MerkleRootMismatch", 0, false);
        }

        total_vcu = total_vcu.saturating_add(vcu);
        if total_vcu > max_vcu {
            return (false, "VcuBudgetExceeded", total_vcu, has_s1);
        }
    }

    if has_s1 {
        let mut has_p2mr = false;
        for out in outputs {
            match out.classify() {
                OutputScriptKind::OpReturn => {}
                OutputScriptKind::WitnessV2P2mr(_) => has_p2mr = true,
                OutputScriptKind::LegacyOrUnupgraded => {
                    return (false, "InvalidS1DrainOutput", total_vcu, true);
                }
            }
        }
        if !has_p2mr {
            return (false, "InvalidS1DrainOutput", total_vcu, true);
        }
    }

    for stack in input_witnesses {
        let cb = match CompactControlBlock::from_bytes(&stack[stack.len() - 1]) {
            Ok(c) => c,
            Err(_) => return (false, "MalformedControlBlock", 0, has_s1),
        };
        if cb.leaf_version == LEAF_VERSION_CLASSICAL {
            let refs: Vec<&[u8]> = stack.iter().map(Vec::as_slice).collect();
            if verify_p2mr_spend(merkle_root, sighash, &refs).is_err() {
                return (false, "VerificationFailed", 0, has_s1);
            }
        } else if cb.leaf_version == profile.lattice_lv() {
            if MlDsa44Suite.verify(&stack[1], sighash, &stack[0]).is_err() {
                return (false, "VerificationFailed", 0, has_s1);
            }
        } else if cb.leaf_version == profile.hash_lv()
            && SlhDsaSha2_128sSuite
                .verify(&stack[1], sighash, &stack[0])
                .is_err()
        {
            return (false, "VerificationFailed", 0, has_s1);
        }
    }

    (true, "OK", total_vcu, has_s1)
}

#[derive(Serialize)]
struct LeafSummaryJson {
    leaf_version_hex: String,
    alg_tag_hex: String,
    depth: usize,
    script_bytes: usize,
    control_block_bytes: usize,
    pk_commitment_hex: String,
}

#[derive(Serialize)]
struct DeriveOutputJson {
    network: String,
    leaf_profile: &'static str,
    address: String,
    script_pubkey_hex: String,
    merkle_root_hex: String,
    leaves: Vec<LeafSummaryJson>,
}

#[derive(Serialize)]
struct SpendOutputJson {
    ok: bool,
    consensus_status: &'static str,
    network: String,
    leaf_profile: &'static str,
    receive_address: String,
    merkle_root_hex: String,
    selected_suite_hex: String,
    selected_alg_tag_hex: String,
    selected_lifecycle_state: &'static str,
    dest_kind: &'static str,
    counter_rollback_recovered: bool,
    s1_drain_enforced: bool,
    input_count: usize,
    witness_elements_per_input: usize,
    witness_item_bytes: Vec<usize>,
    control_block_bytes: usize,
    tx_non_witness_bytes: usize,
    tx_witness_bytes: usize,
    tx_weight_wu: usize,
    tx_vbytes: usize,
    vcu_per_input: u32,
    total_vcu: u32,
    txid: String,
    wtxid: String,
    raw_tx_hex_sha256: String,
}

#[derive(Serialize)]
struct SuiteBenchJson {
    suite_id_hex: &'static str,
    alg_tag_hex: &'static str,
    suite_name: &'static str,
    vcu_cost: u32,
    iterations: usize,
    min_ns: u64,
    median_ns: u64,
    p95_ns: u64,
    max_ns: u64,
}

#[derive(Serialize)]
struct BenchReportJson {
    iterations: usize,
    suites: Vec<SuiteBenchJson>,
}

fn get_flag(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn has_switch(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn load_demo_bundle(network: AgileNetwork) -> Result<AddressKeyBundle, String> {
    let seed = mnemonic_to_bip39_seed(DEFAULT_DEMO_MNEMONIC, "");
    let master = MasterExtendedSeed::from_bip39_seed(&seed).map_err(|e| e.to_string())?;
    derive_address_bundle(
        &master,
        network,
        HARDENED_BIT,
        KeyRole::ExternalReceive,
        HARDENED_BIT,
    )
    .map_err(|e| e.to_string())
}

fn run_derive(args: &[String]) -> Result<(), String> {
    let net_str = get_flag(args, "--network").unwrap_or_else(|| "signet".to_string());
    let network = parse_network(&net_str)?;
    let profile = LeafProfileMode::parse(
        &get_flag(args, "--leaf-profile").unwrap_or_else(|| "default".to_string()),
    )?;
    let bundle = load_demo_bundle(network)?;
    let tree = build_profile_three_leaf_tree(&bundle, network, profile)?;

    let leaves = tree
        .leaves
        .iter()
        .map(|(lv, alg, script, cb, commit)| LeafSummaryJson {
            leaf_version_hex: format!("{lv:#04x}"),
            alg_tag_hex: format!("{alg:#04x}"),
            depth: cb.depth(),
            script_bytes: script.len(),
            control_block_bytes: cb.to_bytes().len(),
            pk_commitment_hex: hex::encode(commit),
        })
        .collect();

    let out = DeriveOutputJson {
        network: net_str,
        leaf_profile: profile.as_str(),
        address: tree.address,
        script_pubkey_hex: hex::encode(tree.script_pubkey),
        merkle_root_hex: hex::encode(tree.merkle_root),
        leaves,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn simulate_counter_rollback_recovery(
    bundle: &AddressKeyBundle,
    sighash: &[u8; 32],
    outputs: &[TxOutputScript],
    wallet_policy: &SuiteHealthPolicy,
) -> Result<Vec<Vec<u8>>, String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos();
    let wal_dir = env::temp_dir().join(format!("bitagile-s4b-wal-{}-{}", process::id(), nanos));
    fs::create_dir_all(&wal_dir).map_err(|e| e.to_string())?;
    let state_file = wal_dir.join("counter_state.json");

    let res = (|| -> Result<Vec<Vec<u8>>, String> {
        let auth_key = StorageAuthKey::new([0x3cu8; 32]);
        let slot_cfg = DeviceSlotConfig::new(7, [0xa5u8; 16]).map_err(|e| e.to_string())?;
        let mut store = AtomicCounterStore::open_or_init(&state_file, slot_cfg, auth_key)
            .map_err(|e| e.to_string())?;

        // 1. Legitimate initial stateful advance (counter = 0 leased, next = 1 persisted):
        let first = FailoverSelector::sign_stateful_with_stateless_fallback(
            bundle,
            sighash,
            outputs,
            wallet_policy,
            &mut store,
        )
        .map_err(|e| e.to_string())?;
        if !matches!(first, StatefulOrFallbackOutcome::StatefulMockSigned { .. }) {
            return Err("expected initial stateful mock signature to succeed".to_string());
        }

        // Corrupt the persisted WAL state MAC on disk to simulate backup rollback / tampering:
        let mut raw = fs::read(&state_file).map_err(|e| e.to_string())?;
        let mid_idx = raw.len() / 2;
        if let Some(mid) = raw.get_mut(mid_idx) {
            *mid ^= 0x01;
        }
        fs::write(&state_file, &raw).map_err(|e| e.to_string())?;

        // Re-open store and verify transparent stateless 0xc4 SLH-DSA-SHA2-128s fallback!
        let auth_key2 = StorageAuthKey::new([0x3cu8; 32]);
        let slot_cfg2 = DeviceSlotConfig::new(7, [0xa5u8; 16]).map_err(|e| e.to_string())?;
        let mut reopened = AtomicCounterStore::open_or_init(&state_file, slot_cfg2, auth_key2)
            .map_err(|e| e.to_string())?;
        let fallback = FailoverSelector::sign_stateful_with_stateless_fallback(
            bundle,
            sighash,
            outputs,
            wallet_policy,
            &mut reopened,
        )
        .map_err(|e| e.to_string())?;
        match fallback {
            StatefulOrFallbackOutcome::StatelessSlhDsaFallback(pkg) => Ok(pkg.witness_stack),
            StatefulOrFallbackOutcome::StatefulMockSigned { .. } => {
                Err("expected corrupted WAL to trigger StatelessSlhDsaFallback".to_string())
            }
        }
    })();

    let _ = fs::remove_dir_all(&wal_dir);
    res
}

fn run_sign_or_verify(args: &[String], allow_forced_invalid: bool) -> Result<(), String> {
    let net_str = get_flag(args, "--network").unwrap_or_else(|| "signet".to_string());
    let network = parse_network(&net_str)?;
    let profile = LeafProfileMode::parse(
        &get_flag(args, "--leaf-profile").unwrap_or_else(|| "default".to_string()),
    )?;
    let st_classical =
        parse_state(&get_flag(args, "--classical").unwrap_or_else(|| "S0".to_string()))?;
    let st_lattice = parse_state(&get_flag(args, "--lattice").unwrap_or_else(|| "S0".to_string()))?;
    let st_hash = parse_state(&get_flag(args, "--hash").unwrap_or_else(|| "S0".to_string()))?;
    let dest_kind =
        DestKind::parse(&get_flag(args, "--dest-kind").unwrap_or_else(|| "p2mr".to_string()))?;
    let include_op_return = has_switch(args, "--include-op-return");
    let simulate_rollback = has_switch(args, "--simulate-counter-rollback");
    let repeat_inputs: usize = get_flag(args, "--repeat-inputs")
        .map(|s| s.parse::<usize>().map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or(1);
    let max_vcu: u32 = get_flag(args, "--max-vcu")
        .map(|s| s.parse::<u32>().map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or(MAX_BLOCK_VCU);
    let sighash = match get_flag(args, "--sighash-hex") {
        Some(h) => parse_hex_32(&h)?,
        None => [0x42u8; 32],
    };

    let bundle = load_demo_bundle(network)?;
    let tree = build_profile_three_leaf_tree(&bundle, network, profile)?;

    let mut wallet_policy = SuiteHealthPolicy::all_active_s0();
    wallet_policy.set_state(LEAF_VERSION_CLASSICAL, st_classical);
    wallet_policy.set_state(LEAF_VERSION_LATTICE, st_lattice);
    wallet_policy.set_state(LEAF_VERSION_HASH, st_hash);

    let outputs = build_destination_outputs(&bundle, dest_kind, include_op_return, &wallet_policy)?;

    let (chosen_lv, chosen_alg, chosen_state, witness_stack, vcu_per_input, rollback_recovered) =
        if let Some(forced_hex) = get_flag(args, "--force-suite") {
            let raw = forced_hex.trim_start_matches("0x");
            let lv = u8::from_str_radix(raw, 16).map_err(|e| e.to_string())?;
            let st = if lv == LEAF_VERSION_CLASSICAL {
                st_classical
            } else if lv == profile.lattice_lv() {
                st_lattice
            } else if lv == profile.hash_lv() {
                st_hash
            } else {
                return Err(format!(
                    "forced suite {lv:#04x} does not match profile {}",
                    profile.as_str()
                ));
            };
            let (stack, alg, vcu) = sign_specific_leaf(&bundle, &tree, lv, &sighash)?;
            (lv, alg, st, stack, vcu, false)
        } else if simulate_rollback && profile == LeafProfileMode::DefaultSpec01 {
            let stack =
                simulate_counter_rollback_recovery(&bundle, &sighash, &outputs, &wallet_policy)?;
            (
                LEAF_VERSION_HASH,
                SlhDsaSha2_128sSuite::ALG_TAG,
                st_hash,
                stack,
                SlhDsaSha2_128sSuite::VCU_COST,
                true,
            )
        } else {
            // Automatic FailoverSelector routing:
            let selected = FailoverSelector::select_spend_leaf(&bundle.tree, &wallet_policy)
                .map_err(|e| e.to_string())?;
            let mapped_lv = match selected.compiled_leaf.leaf.leaf_version {
                LEAF_VERSION_CLASSICAL => LEAF_VERSION_CLASSICAL,
                LEAF_VERSION_LATTICE => profile.lattice_lv(),
                _ => profile.hash_lv(),
            };
            let (stack, alg, vcu) = sign_specific_leaf(&bundle, &tree, mapped_lv, &sighash)?;
            (mapped_lv, alg, selected.lifecycle_state, stack, vcu, false)
        };

    let input_witnesses: Vec<Vec<Vec<u8>>> = vec![witness_stack.clone(); repeat_inputs];
    let (raw_tx, txid, wtxid, non_wit_bytes, wit_bytes, weight_wu, vbytes) =
        serialize_segwit_transaction(&input_witnesses, &outputs);

    let (ok, status_str, total_vcu, s1_enforced) = evaluate_transaction_consensus(
        &tree.merkle_root,
        &sighash,
        &input_witnesses,
        &outputs,
        profile,
        st_classical,
        st_lattice,
        st_hash,
        max_vcu,
    );

    if !ok && !allow_forced_invalid {
        return Err(format!("spend rejected by consensus policy: {status_str}"));
    }

    let item_lens: Vec<usize> = witness_stack.iter().map(Vec::len).collect();
    let cb_bytes = witness_stack.last().map_or(0, Vec::len);
    let raw_sha = hex::encode(Sha256::digest(&raw_tx));

    let out = SpendOutputJson {
        ok,
        consensus_status: status_str,
        network: net_str,
        leaf_profile: profile.as_str(),
        receive_address: tree.address,
        merkle_root_hex: hex::encode(tree.merkle_root),
        selected_suite_hex: format!("{chosen_lv:#04x}"),
        selected_alg_tag_hex: format!("{chosen_alg:#04x}"),
        selected_lifecycle_state: state_label(chosen_state),
        dest_kind: dest_kind.as_str(),
        counter_rollback_recovered: rollback_recovered,
        s1_drain_enforced: s1_enforced,
        input_count: repeat_inputs,
        witness_elements_per_input: witness_stack.len(),
        witness_item_bytes: item_lens,
        control_block_bytes: cb_bytes,
        tx_non_witness_bytes: non_wit_bytes,
        tx_witness_bytes: wit_bytes,
        tx_weight_wu: weight_wu,
        tx_vbytes: vbytes,
        vcu_per_input,
        total_vcu,
        txid,
        wtxid,
        raw_tx_hex_sha256: raw_sha,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn measure_suite_ns<F>(
    iterations: usize,
    mut verify_once: F,
) -> Result<(u64, u64, u64, u64), String>
where
    F: FnMut() -> Result<(), String>,
{
    for _ in 0..5 {
        verify_once()?;
    }
    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        verify_once()?;
        let elapsed_ns = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
        samples.push(elapsed_ns);
    }
    samples.sort_unstable();
    let min_ns = samples.first().copied().unwrap_or(0);
    let median_ns = samples.get(iterations / 2).copied().unwrap_or(0);
    let p95_idx = (iterations.saturating_mul(95) / 100).min(iterations.saturating_sub(1));
    let p95_ns = samples.get(p95_idx).copied().unwrap_or(0);
    let max_ns = samples.last().copied().unwrap_or(0);
    Ok((min_ns, median_ns, p95_ns, max_ns))
}

fn run_bench_verify(args: &[String]) -> Result<(), String> {
    let iterations: usize = get_flag(args, "--iterations")
        .map(|s| s.parse::<usize>().map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or(100);
    if iterations == 0 {
        return Err("--iterations must be >= 1".to_string());
    }

    let bundle = load_demo_bundle(AgileNetwork::Signet)?;
    let tree = build_profile_three_leaf_tree(
        &bundle,
        AgileNetwork::Signet,
        LeafProfileMode::DefaultSpec01,
    )?;
    let sighash = [0x42u8; 32];

    let (wit_c0, _, _) = sign_specific_leaf(&bundle, &tree, LEAF_VERSION_CLASSICAL, &sighash)?;
    let (wit_c2, _, _) = sign_specific_leaf(&bundle, &tree, LEAF_VERSION_LATTICE, &sighash)?;
    let (wit_c4, _, _) = sign_specific_leaf(&bundle, &tree, LEAF_VERSION_HASH, &sighash)?;

    let (c0_min, c0_med, c0_p95, c0_max) = measure_suite_ns(iterations, || {
        let refs: Vec<&[u8]> = wit_c0.iter().map(Vec::as_slice).collect();
        verify_p2mr_spend(&tree.merkle_root, &sighash, &refs)
            .map(|_| ())
            .map_err(|e| e.to_string())
    })?;

    let (c2_min, c2_med, c2_p95, c2_max) = measure_suite_ns(iterations, || {
        let refs: Vec<&[u8]> = wit_c2.iter().map(Vec::as_slice).collect();
        verify_p2mr_spend(&tree.merkle_root, &sighash, &refs)
            .map(|_| ())
            .map_err(|e| e.to_string())
    })?;

    let (c4_min, c4_med, c4_p95, c4_max) = measure_suite_ns(iterations, || {
        let refs: Vec<&[u8]> = wit_c4.iter().map(Vec::as_slice).collect();
        verify_p2mr_spend(&tree.merkle_root, &sighash, &refs)
            .map(|_| ())
            .map_err(|e| e.to_string())
    })?;

    let report = BenchReportJson {
        iterations,
        suites: vec![
            SuiteBenchJson {
                suite_id_hex: "0xc0",
                alg_tag_hex: "0x00",
                suite_name: "secp256k1_schnorr",
                vcu_cost: SchnorrSecp256k1Suite::VCU_COST,
                iterations,
                min_ns: c0_min,
                median_ns: c0_med,
                p95_ns: c0_p95,
                max_ns: c0_max,
            },
            SuiteBenchJson {
                suite_id_hex: "0xc2",
                alg_tag_hex: "0x03",
                suite_name: "ml_dsa_44",
                vcu_cost: MlDsa44Suite::VCU_COST,
                iterations,
                min_ns: c2_min,
                median_ns: c2_med,
                p95_ns: c2_p95,
                max_ns: c2_max,
            },
            SuiteBenchJson {
                suite_id_hex: "0xc4",
                alg_tag_hex: "0x12",
                suite_name: "slh_dsa_sha2_128s",
                vcu_cost: SlhDsaSha2_128sSuite::VCU_COST,
                iterations,
                min_ns: c4_min,
                median_ns: c4_med,
                p95_ns: c4_p95,
                max_ns: c4_max,
            },
        ],
    };

    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(subcmd) = args.first().map(String::as_str) else {
        eprintln!(
            "Usage: bitagile-demo-cli <derive | sign-spend | verify-tx | bench-verify> [options]"
        );
        process::exit(2);
    };

    let res = match subcmd {
        "derive" => run_derive(&args[1..]),
        "sign-spend" => run_sign_or_verify(&args[1..], false),
        "verify-tx" => run_sign_or_verify(&args[1..], true),
        "bench-verify" => run_bench_verify(&args[1..]),
        other => Err(format!("unknown subcommand '{other}'")),
    };

    if let Err(err) = res {
        eprintln!("bitagile-demo-cli error: {err}");
        process::exit(1);
    }
}
