use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bitcoin::hashes::Hash;
use bitcoin::opcodes::all::OP_CHECKSIG;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::{
    Address, BlockHash, CompressedPublicKey, Network, ScriptBuf, Txid, WPubkeyHash, WScriptHash,
    WitnessProgram, WitnessVersion, XOnlyPublicKey,
};
use exposure_pipeline::aggregate::{
    compute_basis_points_half_to_even, ExposureAggregator, DEFAULT_SATOSHI_ERA_HEIGHT_THRESHOLD,
};
use exposure_pipeline::dataset::{
    serialize_deterministic_json, validate_and_emit_dataset, DatasetBlock, DatasetSource,
    ExpectedTxOutSetInfo, ExposureDataset,
};
use exposure_pipeline::error::PipelineError;
use exposure_pipeline::history::{
    scan_spend_history, BlockHistorySource, BlockSpendData, HistoryScanConfig,
};
use exposure_pipeline::rpc::parse_btc_decimal_str_to_sats;
use exposure_pipeline::snapshot::{
    compress_amount, decompress_amount, parse_snapshot_file, parse_snapshot_reader,
    write_snapshot_v2_file, write_snapshot_v2_writer, SnapshotCoin, SnapshotHeader,
    SNAPSHOT_MAGIC_BYTES, SUPPORTED_SNAPSHOT_VERSION,
};
use exposure_pipeline::spkset::{spk_key, SpkSet};
use serde_json::Value;

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn schema_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/exposure/schema/dataset.v1.schema.json")
}

fn secp_pubkey(seed_byte: u8) -> PublicKey {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[seed_byte; 32]).expect("valid secret key");
    PublicKey::from_secret_key(&secp, &sk)
}

fn p2pk_compressed_script(pk: &PublicKey) -> ScriptBuf {
    let ser = pk.serialize();
    let mut bytes = Vec::with_capacity(35);
    bytes.push(33);
    bytes.extend_from_slice(&ser);
    bytes.push(OP_CHECKSIG.to_u8());
    ScriptBuf::from_bytes(bytes)
}

fn p2pk_uncompressed_script(pk: &PublicKey) -> ScriptBuf {
    let ser = pk.serialize_uncompressed();
    let mut bytes = Vec::with_capacity(67);
    bytes.push(65);
    bytes.extend_from_slice(&ser);
    bytes.push(OP_CHECKSIG.to_u8());
    ScriptBuf::from_bytes(bytes)
}

fn sample_fixture_coins() -> Vec<SnapshotCoin> {
    let mut even_pk = None;
    let mut odd_pk = None;
    for b in 1u8..=64 {
        let pk = secp_pubkey(b);
        if pk.serialize()[0] == 0x02 && even_pk.is_none() {
            even_pk = Some(pk);
        } else if pk.serialize()[0] == 0x03 && odd_pk.is_none() {
            odd_pk = Some(pk);
        }
        if even_pk.is_some() && odd_pk.is_some() {
            break;
        }
    }
    let pk_even = even_pk.expect("found even pubkey");
    let pk_odd = odd_pk.expect("found odd pubkey");

    let p2pkh = Address::p2pkh(CompressedPublicKey(pk_even), Network::Regtest).script_pubkey();
    let redeem = ScriptBuf::from_bytes(vec![0x51]);
    let p2sh = Address::p2sh(&redeem, Network::Regtest)
        .expect("p2sh")
        .script_pubkey();
    let p2wpkh = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x11; 20]));
    let p2wsh = ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array([0x22; 32]));
    let xonly = XOnlyPublicKey::from(pk_even);
    let secp = Secp256k1::verification_only();
    let p2tr = ScriptBuf::new_p2tr(&secp, xonly, None);
    let p2mr = Address::from_witness_program(
        WitnessProgram::new(WitnessVersion::V2, &[0x77; 32]).expect("v2"),
        Network::Regtest,
    )
    .script_pubkey();
    let nonstd = ScriptBuf::from_bytes(vec![0x51, 0x87]);

    let tx1 = Txid::from_byte_array([0xaa; 32]);
    let tx2 = Txid::from_byte_array([0xbb; 32]);
    let tx3 = Txid::from_byte_array([0xcc; 32]);

    vec![
        SnapshotCoin {
            txid: tx1,
            vout: 0,
            height: 100,
            is_coinbase: true,
            value_sats: 5_000_000_000,
            script_pubkey: p2pk_compressed_script(&pk_even),
        },
        SnapshotCoin {
            txid: tx1,
            vout: 1,
            height: 100,
            is_coinbase: false,
            value_sats: 123_456_789,
            script_pubkey: p2pk_compressed_script(&pk_odd),
        },
        SnapshotCoin {
            txid: tx1,
            vout: 2,
            height: 200,
            is_coinbase: false,
            value_sats: 500_000,
            script_pubkey: p2pkh,
        },
        SnapshotCoin {
            txid: tx1,
            vout: 300,
            height: 200,
            is_coinbase: false,
            value_sats: 750_000,
            script_pubkey: p2sh,
        },
        SnapshotCoin {
            txid: tx2,
            vout: 0,
            height: 54_317,
            is_coinbase: false,
            value_sats: 1_000_000_000,
            script_pubkey: p2pk_uncompressed_script(&pk_even),
        },
        SnapshotCoin {
            txid: tx2,
            vout: 1,
            height: 60_000,
            is_coinbase: false,
            value_sats: 1,
            script_pubkey: p2pk_uncompressed_script(&pk_odd),
        },
        SnapshotCoin {
            txid: tx3,
            vout: 0,
            height: 70_000,
            is_coinbase: false,
            value_sats: 2_000_000,
            script_pubkey: p2wpkh.clone(),
        },
        SnapshotCoin {
            txid: tx3,
            vout: 1,
            height: 70_001,
            is_coinbase: false,
            value_sats: 3_000_000,
            script_pubkey: p2wpkh,
        },
        SnapshotCoin {
            txid: tx3,
            vout: 2,
            height: 75_000,
            is_coinbase: false,
            value_sats: 4_000_000,
            script_pubkey: p2wsh,
        },
        SnapshotCoin {
            txid: tx3,
            vout: 3,
            height: 80_000,
            is_coinbase: false,
            value_sats: 6_000_000,
            script_pubkey: p2tr,
        },
        SnapshotCoin {
            txid: tx3,
            vout: 4,
            height: 85_000,
            is_coinbase: false,
            value_sats: 8_000_000,
            script_pubkey: p2mr,
        },
        SnapshotCoin {
            txid: tx3,
            vout: 5,
            height: 85_000,
            is_coinbase: false,
            value_sats: 10_000,
            script_pubkey: nonstd,
        },
    ]
}

#[test]
fn amount_compression_roundtrips_boundary_values() {
    let cases = [
        0u64,
        1,
        9,
        10,
        100,
        546,
        10_000,
        123_456_789,
        100_000_000,
        5_000_000_000,
        2_100_000_000_000_000,
    ];
    for sats in cases {
        let c = compress_amount(sats);
        assert_eq!(
            decompress_amount(c),
            sats,
            "amount roundtrip failed for {sats}"
        );
    }
}

#[test]
fn btc_decimal_string_parser_is_exact_to_one_satoshi() {
    assert_eq!(parse_btc_decimal_str_to_sats("0").unwrap(), 0);
    assert_eq!(parse_btc_decimal_str_to_sats("0.00000001").unwrap(), 1);
    assert_eq!(parse_btc_decimal_str_to_sats("1e-8").unwrap(), 1);
    assert_eq!(
        parse_btc_decimal_str_to_sats("19843210.87654321").unwrap(),
        1_984_321_087_654_321
    );
    assert!(parse_btc_decimal_str_to_sats("1.000000001").is_err());
    assert!(parse_btc_decimal_str_to_sats("-1.0").is_err());
}

#[test]
fn snapshot_v2_fixture_parses_all_compressed_and_raw_script_types_and_rejects_bad_headers() {
    let fdir = fixture_dir();
    fs::create_dir_all(&fdir).unwrap();
    let fixture_path = fdir.join("regtest_sample_v2.utxo");

    let expected_coins = sample_fixture_coins();
    let base_hash = BlockHash::from_byte_array([0x55; 32]);
    let regtest_magic = [0xfa, 0xbf, 0xb5, 0xda];

    let mut expected_bytes = Vec::new();
    write_snapshot_v2_writer(
        &mut expected_bytes,
        regtest_magic,
        base_hash,
        &expected_coins,
    )
    .unwrap();
    if fixture_path.exists() {
        let on_disk = fs::read(&fixture_path).unwrap();
        assert_eq!(on_disk, expected_bytes, "committed utxo fixture drifted");
    } else {
        write_snapshot_v2_file(&fixture_path, regtest_magic, base_hash, &expected_coins).unwrap();
    }

    let mut parsed = Vec::new();
    let hdr = parse_snapshot_file(&fixture_path, |coin| {
        parsed.push(coin);
        Ok(())
    })
    .unwrap();

    assert_eq!(hdr.version, SUPPORTED_SNAPSHOT_VERSION);
    assert_eq!(hdr.network_magic, regtest_magic);
    assert_eq!(hdr.base_blockhash, base_hash);
    assert_eq!(hdr.coins_count, expected_coins.len() as u64);
    assert_eq!(hdr.detect_network(), Some((Network::Regtest, "regtest")));
    assert_eq!(parsed, expected_coins);

    let mut bad_magic = expected_bytes.clone();
    bad_magic[0] = b'U';
    assert!(matches!(
        parse_snapshot_reader(bad_magic.as_slice(), |_| Ok(())),
        Err(PipelineError::InvalidSnapshotMagic)
    ));

    for bad_ver in [1u16, 3u16] {
        let mut buf = expected_bytes.clone();
        buf[5..7].copy_from_slice(&bad_ver.to_le_bytes());
        assert!(matches!(
            parse_snapshot_reader(buf.as_slice(), |_| Ok(())),
            Err(PipelineError::UnsupportedSnapshotVersion(v)) if v == bad_ver
        ));
    }

    let mut trailing = expected_bytes;
    trailing.push(0x00);
    assert!(matches!(
        parse_snapshot_reader(trailing.as_slice(), |_| Ok(())),
        Err(PipelineError::CorruptSnapshot(_))
    ));
    assert_eq!(SNAPSHOT_MAGIC_BYTES, [b'u', b't', b'x', b'o', 0xff]);
}

struct MockChain {
    blocks: Vec<BlockSpendData>,
    fail_once_at_height: Option<u32>,
    failed_already: AtomicBool,
    fetch_calls: AtomicUsize,
}

impl BlockHistorySource for MockChain {
    fn fetch_block_spends(&self, height: u32) -> Result<BlockSpendData, PipelineError> {
        self.fetch_calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_once_at_height == Some(height)
            && !self.failed_already.swap(true, Ordering::SeqCst)
        {
            return Err(PipelineError::Rpc(format!(
                "injected transient RPC interruption at height {height}"
            )));
        }
        Ok(self.blocks[height as usize].clone())
    }
}

#[test]
fn stage3_spend_history_resumes_cleanly_from_checkpoint_without_rescanning_completed_waves() {
    let coins = sample_fixture_coins();
    let spk_p2pkh = coins[2].script_pubkey.clone();
    let spk_p2wpkh = coins[6].script_pubkey.clone();
    let spk_p2wsh = coins[8].script_pubkey.clone();

    let mut blocks = Vec::new();
    for h in 0..=11u32 {
        let ts = if h <= 5 { 1_231_006_505 } else { 1_272_844_800 };
        let spent = match h {
            2 => vec![spk_p2pkh.clone()],
            6 => vec![spk_p2wpkh.clone()],
            10 => vec![spk_p2wsh.clone()],
            _ => Vec::new(),
        };
        blocks.push(BlockSpendData {
            block_time: ts,
            spent_prevout_scripts: spent,
        });
    }

    let raw_keys: Vec<_> = coins.iter().map(|c| spk_key(&c.script_pubkey)).collect();
    let spk_set = SpkSet::from_keys(raw_keys.clone());
    assert_eq!(spk_set.len(), 11);

    let tmp = tempfile::tempdir().unwrap();
    let base_hash = BlockHash::from_byte_array([0x99; 32]);
    let cfg = HistoryScanConfig {
        concurrency: 1,
        chunk_size: 1,
    };

    let mock = MockChain {
        blocks,
        fail_once_at_height: Some(9),
        failed_already: AtomicBool::new(false),
        fetch_calls: AtomicUsize::new(0),
    };

    let err = scan_spend_history(&mock, 11, base_hash, &spk_set, tmp.path(), cfg);
    assert!(err.is_err());
    assert!(tmp.path().join("history_checkpoint.json").exists());

    mock.fetch_calls.store(0, Ordering::SeqCst);
    let resumed_set = SpkSet::from_keys(raw_keys);
    let years = scan_spend_history(&mock, 11, base_hash, &resumed_set, tmp.path(), cfg).unwrap();

    assert_eq!(mock.fetch_calls.load(Ordering::SeqCst), 4);
    assert_eq!(&years[0..=5], &[2009; 6]);
    assert_eq!(&years[6..=11], &[2010; 6]);
    assert!(resumed_set.is_spent(&spk_key(&spk_p2pkh)));
    assert!(resumed_set.is_spent(&spk_key(&spk_p2wpkh)));
    assert!(resumed_set.is_spent(&spk_key(&spk_p2wsh)));
    assert!(!resumed_set.is_spent(&spk_key(&coins[3].script_pubkey)));
}

#[test]
fn aggregation_reconciles_hand_computed_totals_satoshi_era_and_half_to_even_basis_points() {
    assert_eq!(compute_basis_points_half_to_even(1, 20_000).basis_points, 0);
    assert_eq!(compute_basis_points_half_to_even(3, 20_000).basis_points, 2);

    let coins = sample_fixture_coins();
    let raw_keys: Vec<_> = coins.iter().map(|c| spk_key(&c.script_pubkey)).collect();
    let spk_set = SpkSet::from_keys(raw_keys);
    spk_set.mark_spent(&spk_key(&coins[6].script_pubkey));
    spk_set.mark_spent(&spk_key(&coins[8].script_pubkey));

    let mut block_years = vec![2010u16; 90_000];
    for y in &mut block_years[0..=200] {
        *y = 2009;
    }
    for y in &mut block_years[70_000..90_000] {
        *y = 2026;
    }

    let mut agg = ExposureAggregator::new(Network::Signet, DEFAULT_SATOSHI_ERA_HEIGHT_THRESHOLD);
    for c in &coins {
        agg.observe_coin(c, &spk_set, &block_years);
    }

    let expected_t1 = 6_123_456_790 + 6_000_000 + 5_000_000 + 4_000_000;
    let expected_t2 = 1_250_000 + 10_000;
    let expected_t3 = 8_000_000;
    let expected_total = expected_t1 + expected_t2 + expected_t3;

    assert_eq!(agg.totals.outputs, 12);
    assert_eq!(agg.totals.sats, expected_total);
    assert_eq!(agg.by_tier["T1"].sats, expected_t1);
    assert_eq!(agg.by_tier["T2"].sats, expected_t2);
    assert_eq!(agg.by_tier["T3"].sats, expected_t3);
    assert_eq!(agg.satoshi_era_p2pk.outputs, 2);
    assert_eq!(agg.satoshi_era_p2pk.sats, 5_123_456_789);
    assert_eq!(agg.by_class["P2PK_EXPOSED"].outputs, 4);
    assert_eq!(agg.by_class["REUSED_HASH_EXPOSED"].outputs, 2);
    assert_eq!(agg.by_class["SCRIPT_REVEALED"].outputs, 1);
    assert_eq!(agg.by_class["HASH_PROTECTED"].outputs, 2);
    assert_eq!(agg.by_class["P2TR_KEYPATH_EXPOSED"].outputs, 1);
    assert_eq!(agg.by_class["P2MR"].outputs, 1);
    assert_eq!(agg.by_class["OTHER"].outputs, 1);
    assert_eq!(agg.by_creation_year["2009"]["T1"].outputs, 2);
    assert_eq!(agg.by_creation_year["2009"]["T2"].outputs, 2);
    assert_eq!(agg.by_creation_year["2026"]["T3"].outputs, 1);

    let mut main_agg =
        ExposureAggregator::new(Network::Bitcoin, DEFAULT_SATOSHI_ERA_HEIGHT_THRESHOLD);
    for c in &coins {
        main_agg.observe_coin(c, &spk_set, &block_years);
    }
    assert_eq!(main_agg.by_tier["T3"].sats, 0);
    assert_eq!(main_agg.by_tier["T1"].sats, expected_t1 + expected_t3);
}

#[test]
fn deterministic_serialization_r4_mismatch_abort_and_json_schema_validation() {
    let coins = sample_fixture_coins();
    let raw_keys: Vec<_> = coins.iter().map(|c| spk_key(&c.script_pubkey)).collect();
    let spk_set = SpkSet::from_keys(raw_keys);
    let block_years = vec![2026u16; 90_000];

    let mut agg = ExposureAggregator::new(Network::Bitcoin, DEFAULT_SATOSHI_ERA_HEIGHT_THRESHOLD);
    for c in &coins {
        agg.observe_coin(c, &spk_set, &block_years);
    }

    let base_hash = BlockHash::from_byte_array([0x42; 32]);
    let hdr = SnapshotHeader {
        version: 2,
        network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
        base_blockhash: base_hash,
        coins_count: coins.len() as u64,
    };

    let dataset = ExposureDataset::from_aggregator(
        "main".to_string(),
        DatasetBlock {
            height: 85_000,
            hash: base_hash.to_string(),
            time: 1_765_000_000,
        },
        DatasetSource {
            bitcoin_core_version: "Satoshi:29.4.0".to_string(),
            pipeline_commit: "7d97597abcdef".to_string(),
        },
        &agg,
    );

    let bytes_a = serialize_deterministic_json(&dataset).unwrap();
    let bytes_b = serialize_deterministic_json(&dataset).unwrap();
    assert_eq!(bytes_a, bytes_b);

    let bad_out = tempfile::tempdir().unwrap();
    let good_expected = ExpectedTxOutSetInfo {
        height: 85_000,
        block_hash: base_hash,
        txouts: agg.totals.outputs,
        total_amount_sats: agg.totals.sats,
    };

    let mut bad_sats = good_expected.clone();
    bad_sats.total_amount_sats += 1;
    assert!(matches!(
        validate_and_emit_dataset(&agg, &hdr, &bad_sats, &dataset, bad_out.path(), 10, None),
        Err(PipelineError::ValidationMismatch(_))
    ));
    assert_eq!(fs::read_dir(bad_out.path()).unwrap().count(), 0);

    let mut bad_txouts = good_expected.clone();
    bad_txouts.txouts += 1;
    assert!(matches!(
        validate_and_emit_dataset(&agg, &hdr, &bad_txouts, &dataset, bad_out.path(), 10, None),
        Err(PipelineError::ValidationMismatch(_))
    ));
    assert_eq!(fs::read_dir(bad_out.path()).unwrap().count(), 0);

    let mut bad_hash = good_expected.clone();
    bad_hash.block_hash = BlockHash::from_byte_array([0x11; 32]);
    assert!(matches!(
        validate_and_emit_dataset(&agg, &hdr, &bad_hash, &dataset, bad_out.path(), 10, None),
        Err(PipelineError::ValidationMismatch(_))
    ));
    assert_eq!(fs::read_dir(bad_out.path()).unwrap().count(), 0);

    let good_out_1 = tempfile::tempdir().unwrap();
    let good_out_2 = tempfile::tempdir().unwrap();
    let bundle_1 = validate_and_emit_dataset(
        &agg,
        &hdr,
        &good_expected,
        &dataset,
        good_out_1.path(),
        15,
        Some(32 * 1024 * 1024),
    )
    .unwrap();
    let bundle_2 = validate_and_emit_dataset(
        &agg,
        &hdr,
        &good_expected,
        &dataset,
        good_out_2.path(),
        99,
        Some(48 * 1024 * 1024),
    )
    .unwrap();

    let emitted_1 = fs::read(&bundle_1.dataset_path).unwrap();
    let emitted_2 = fs::read(&bundle_2.dataset_path).unwrap();
    assert_eq!(emitted_1, emitted_2);
    assert_eq!(bundle_1.sha256_hex, bundle_2.sha256_hex);
    assert_eq!(
        fs::read(&bundle_1.index_path).unwrap(),
        fs::read(&bundle_2.index_path).unwrap()
    );
    assert!(bundle_1.meta_path.exists());
    assert!(bundle_1.sha256_path.exists());

    let schema_json: Value =
        serde_json::from_slice(&fs::read(schema_path()).expect("read schema")).unwrap();
    let instance_json: Value = serde_json::from_slice(&emitted_1).unwrap();
    validate_json_schema(&schema_json, &schema_json, &instance_json, "$")
        .expect("emitted dataset must conform to dataset.v1.schema.json");

    let mut extra_prop = instance_json.clone();
    extra_prop
        .as_object_mut()
        .unwrap()
        .insert("addresses".to_string(), Value::Array(vec![]));
    assert!(validate_json_schema(&schema_json, &schema_json, &extra_prop, "$").is_err());

    let mut bad_bp = instance_json.clone();
    bad_bp["exposed_share_bp"]["basis_points"] = serde_json::json!(10_001);
    assert!(validate_json_schema(&schema_json, &schema_json, &bad_bp, "$").is_err());

    let mut bad_hex = instance_json;
    bad_hex["block"]["hash"] = serde_json::json!("not_a_64_char_hex_hash");
    assert!(validate_json_schema(&schema_json, &schema_json, &bad_hex, "$").is_err());
}

#[test]
fn published_data_exposure_directory_contains_no_per_address_records() {
    let data_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/exposure");
    assert!(data_dir.join("METHODOLOGY.md").exists());
    assert!(data_dir.join("schema/dataset.v1.schema.json").exists());

    for entry in fs::read_dir(&data_dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("json")
            && path.file_name().and_then(|s| s.to_str()) != Some("index.json")
        {
            let body: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            let schema: Value = serde_json::from_slice(&fs::read(schema_path()).unwrap()).unwrap();
            validate_json_schema(&schema, &schema, &body, "$").unwrap();
        }
    }
}

fn validate_json_schema(
    root_schema: &Value,
    schema: &Value,
    instance: &Value,
    json_path: &str,
) -> Result<(), String> {
    if let Some(ref_str) = schema.get("$ref").and_then(Value::as_str) {
        let target = resolve_json_pointer(root_schema, ref_str)
            .ok_or_else(|| format!("{json_path}: unresolved $ref '{ref_str}'"))?;
        return validate_json_schema(root_schema, target, instance, json_path);
    }

    if let Some(expected_type) = schema.get("type").and_then(Value::as_str) {
        let ok = match expected_type {
            "object" => instance.is_object(),
            "integer" => instance.is_i64() || instance.is_u64(),
            "string" => instance.is_string(),
            "array" => instance.is_array(),
            "boolean" => instance.is_boolean(),
            _ => false,
        };
        if !ok {
            return Err(format!(
                "{json_path}: expected type '{expected_type}', got {instance}"
            ));
        }
    }

    if let Some(c) = schema.get("const") {
        if instance != c {
            return Err(format!("{json_path}: expected const {c}, got {instance}"));
        }
    }

    if let Some(choices) = schema.get("enum").and_then(Value::as_array) {
        if !choices.contains(instance) {
            return Err(format!(
                "{json_path}: value {instance} not in enum {choices:?}"
            ));
        }
    }

    if let Some(num) = instance
        .as_i64()
        .map(i128::from)
        .or_else(|| instance.as_u64().map(i128::from))
    {
        if let Some(min) = schema.get("minimum").and_then(Value::as_i64) {
            if num < i128::from(min) {
                return Err(format!("{json_path}: {num} < minimum {min}"));
            }
        }
        if let Some(max) = schema.get("maximum").and_then(Value::as_i64) {
            if num > i128::from(max) {
                return Err(format!("{json_path}: {num} > maximum {max}"));
            }
        }
    }

    if let Some(s) = instance.as_str() {
        if let Some(min_l) = schema.get("minLength").and_then(Value::as_u64) {
            if (s.len() as u64) < min_l {
                return Err(format!("{json_path}: len {} < minLength {min_l}", s.len()));
            }
        }
        if let Some(max_l) = schema.get("maxLength").and_then(Value::as_u64) {
            if (s.len() as u64) > max_l {
                return Err(format!("{json_path}: len {} > maxLength {max_l}", s.len()));
            }
        }
        if let Some(pat) = schema.get("pattern").and_then(Value::as_str) {
            if !matches_schema_pattern(pat, s) {
                return Err(format!(
                    "{json_path}: string '{s}' does not match pattern '{pat}'"
                ));
            }
        }
    }

    if let Some(obj) = instance.as_object() {
        if let Some(reqs) = schema.get("required").and_then(Value::as_array) {
            for req in reqs {
                let key = req.as_str().unwrap();
                if !obj.contains_key(key) {
                    return Err(format!("{json_path}: missing required key '{key}'"));
                }
            }
        }

        let props = schema.get("properties").and_then(Value::as_object);
        let pat_props = schema.get("patternProperties").and_then(Value::as_object);
        let allow_additional = schema
            .get("additionalProperties")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        for (k, v) in obj {
            let child_path = format!("{json_path}.{k}");
            let mut matched = false;
            if let Some(p_map) = props {
                if let Some(prop_schema) = p_map.get(k) {
                    matched = true;
                    validate_json_schema(root_schema, prop_schema, v, &child_path)?;
                }
            }
            if let Some(pp_map) = pat_props {
                for (pat, pp_schema) in pp_map {
                    if matches_schema_pattern(pat, k) {
                        matched = true;
                        validate_json_schema(root_schema, pp_schema, v, &child_path)?;
                    }
                }
            }
            if !matched && !allow_additional {
                return Err(format!("{json_path}: disallowed additional property '{k}'"));
            }
        }
    }

    let _ = BTreeMap::<String, ()>::new();
    Ok(())
}

fn resolve_json_pointer<'a>(root: &'a Value, ref_str: &str) -> Option<&'a Value> {
    let ptr = ref_str.strip_prefix('#')?;
    root.pointer(ptr)
}

fn matches_schema_pattern(pat: &str, s: &str) -> bool {
    match pat {
        "^[0-9a-f]{64}$" => {
            s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        }
        "^[0-9a-f]{7,64}$" => {
            (7..=64).contains(&s.len()) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        }
        "^[0-9]{4}$" => s.len() == 4 && s.bytes().all(|b| b.is_ascii_digit()),
        _ => false,
    }
}
