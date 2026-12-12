use std::process::Command;
use std::str::FromStr;

use bitcoin::{Address, Network, ScriptBuf, WitnessProgram, WitnessVersion};
use exposure_scanner::backend::esplora::{emit_privacy_warning, ESPLORA_PRIVACY_WARNING};
use exposure_scanner::backend::fixture::FixtureBackend;
use exposure_scanner::classify::{
    classify, ExposureClass, ItemFlag, OutputKind, RiskTier, ScriptHistory, UtxoInfo,
};
use exposure_scanner::error::ScannerError;
use exposure_scanner::input::{parse_address_list, parse_descriptors, ScanTarget};
use exposure_scanner::report::{render_markdown, run_scan, ExposureReport};
use serde_json::Value;

fn sample_utxo(sats: u64) -> UtxoInfo {
    UtxoInfo {
        txid: "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
        vout: 0,
        value_sats: sats,
        height: Some(850_000),
    }
}

fn p2mr_address(network: Network) -> (String, ScriptBuf) {
    let prog = WitnessProgram::new(WitnessVersion::V2, &[0x42u8; 32]).expect("valid v2 program");
    let addr = Address::from_witness_program(prog, network);
    let spk = addr.script_pubkey();
    (addr.to_string(), spk)
}

#[test]
fn classify_every_design_section_2_exposure_class() {
    // 1. P2PK_EXPOSED -> T1
    let h_unspent = ScriptHistory {
        utxos: vec![sample_utxo(500_000)],
        ever_spent: false,
        first_spending_txid: None,
        revealed_script_hex: None,
    };
    let c = classify(OutputKind::P2pk, &h_unspent, Network::Bitcoin);
    assert_eq!(c.class, ExposureClass::P2pkExposed);
    assert_eq!(c.tier, RiskTier::T1);

    // 2. P2TR_KEYPATH_EXPOSED -> T1
    let c = classify(OutputKind::P2tr, &h_unspent, Network::Bitcoin);
    assert_eq!(c.class, ExposureClass::P2trKeypathExposed);
    assert_eq!(c.tier, RiskTier::T1);

    // 3. REUSED_HASH_EXPOSED -> T1 (P2PKH / P2WPKH / P2SH-P2WPKH with prior spend)
    let h_reused = ScriptHistory {
        utxos: vec![sample_utxo(250_000)],
        ever_spent: true,
        first_spending_txid: Some("aaaa".repeat(16)),
        revealed_script_hex: None,
    };
    for kind in [
        OutputKind::P2pkh,
        OutputKind::P2wpkh,
        OutputKind::P2shP2wpkh,
    ] {
        let c = classify(kind, &h_reused, Network::Bitcoin);
        assert_eq!(c.class, ExposureClass::ReusedHashExposed);
        assert_eq!(c.tier, RiskTier::T1);
    }

    // 4. SCRIPT_REVEALED -> T1 (P2SH / P2WSH with prior spend)
    for kind in [OutputKind::P2sh, OutputKind::P2wsh] {
        let c = classify(kind, &h_reused, Network::Bitcoin);
        assert_eq!(c.class, ExposureClass::ScriptRevealed);
        assert_eq!(c.tier, RiskTier::T1);
    }

    // 5. HASH_PROTECTED -> T2 (never spent)
    for kind in [
        OutputKind::P2pkh,
        OutputKind::P2wpkh,
        OutputKind::P2sh,
        OutputKind::P2wsh,
    ] {
        let c = classify(kind, &h_unspent, Network::Bitcoin);
        assert_eq!(c.class, ExposureClass::HashProtected);
        assert_eq!(c.tier, RiskTier::T2);
    }

    // 6. P2MR on signet/regtest -> T3
    let c_sig = classify(OutputKind::P2mr, &h_unspent, Network::Signet);
    assert_eq!(c_sig.class, ExposureClass::P2mr);
    assert_eq!(c_sig.tier, RiskTier::T3);
    assert!(c_sig.flags.is_empty());

    // 7. P2MR on mainnet -> T1 + P2MR_PRE_ACTIVATION_UNSAFE
    let c_main = classify(OutputKind::P2mr, &h_unspent, Network::Bitcoin);
    assert_eq!(c_main.class, ExposureClass::P2mr);
    assert_eq!(c_main.tier, RiskTier::T1);
    assert_eq!(c_main.flags, vec![ItemFlag::P2mrPreActivationUnsafe]);

    // 8. EMPTY -> none
    let h_empty = ScriptHistory::default();
    let c_empty = classify(OutputKind::P2wpkh, &h_empty, Network::Bitcoin);
    assert_eq!(c_empty.class, ExposureClass::Empty);
    assert_eq!(c_empty.tier, RiskTier::None);
}

#[test]
fn rejects_private_keys_and_never_logs_xpubs() {
    let xprv_line = "wpkh(xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/84'/0'/0'/0/*)";
    let err = parse_descriptors(xprv_line, Network::Bitcoin, 0, 2).unwrap_err();
    assert!(matches!(err, ScannerError::PrivateKeyRejected { line: 1 }));

    // WIF private key in address list must be rejected.
    let wif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
    let err_wif = parse_address_list(wif, Network::Bitcoin).unwrap_err();
    assert!(matches!(
        err_wif,
        ScannerError::PrivateKeyRejected { line: 1 }
    ));

    // Invalid descriptor containing an xpub must not echo the xpub in the error string.
    let bad_xpub = "invalid_desc(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8)";
    let err_desc = parse_descriptors(bad_xpub, Network::Bitcoin, 0, 2).unwrap_err();
    assert!(!err_desc.to_string().contains("xpub661MyMw"));
}

#[test]
fn fixture_end_to_end_report_schema_and_xpub_sibling_flag() {
    // Public BIP-32 test vector 1 xpub (mainnet).
    let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    let descriptors = format!(
        "wpkh({xpub}/0/*)\n\
         tr({xpub}/1/*)\n\
         pkh({xpub}/2/*)\n\
         sh(wpkh({xpub}/3/*))\n\
         wsh(multi(1,{xpub}/4/*,{xpub}/5/*))\n\
         pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)\n"
    );

    let mut targets = parse_descriptors(&descriptors, Network::Bitcoin, 0, 2)
        .expect("all 6 descriptor families parse cleanly");

    // Add a mainnet P2MR target (must trigger P2MR_PRE_ACTIVATION_UNSAFE).
    let (p2mr_addr, p2mr_spk) = p2mr_address(Network::Bitcoin);
    targets.push(ScanTarget {
        address: p2mr_addr,
        script_pubkey: p2mr_spk,
        output_kind: OutputKind::P2mr,
        descriptor_ref: None,
        from_xpub: false,
    });

    let mut fixture = FixtureBackend::new();
    // desc-0 child 0: REUSED_HASH_EXPOSED -> triggers XPUB_SIBLING_EXPOSED on desc-0 child 1
    fixture.insert_history(
        &targets[0].script_pubkey,
        ScriptHistory {
            utxos: vec![sample_utxo(1_000_000)],
            ever_spent: true,
            first_spending_txid: Some("bb".repeat(32)),
            revealed_script_hex: None,
        },
    );
    // desc-0 child 1: HASH_PROTECTED, receives XPUB_SIBLING_EXPOSED advisory flag
    fixture.insert_history(
        &targets[1].script_pubkey,
        ScriptHistory {
            utxos: vec![sample_utxo(500_000)],
            ever_spent: false,
            first_spending_txid: None,
            revealed_script_hex: None,
        },
    );
    // desc-1 child 0: P2TR_KEYPATH_EXPOSED
    fixture.insert_history(
        &targets[2].script_pubkey,
        ScriptHistory {
            utxos: vec![sample_utxo(2_000_000)],
            ever_spent: false,
            first_spending_txid: None,
            revealed_script_hex: None,
        },
    );
    // desc-4 child 0 (wsh(multi)): SCRIPT_REVEALED
    fixture.insert_history(
        &targets[8].script_pubkey,
        ScriptHistory {
            utxos: vec![sample_utxo(750_000)],
            ever_spent: true,
            first_spending_txid: Some("cc".repeat(32)),
            revealed_script_hex: Some("5121...".to_string()),
        },
    );
    // desc-5 (pk): P2PK_EXPOSED
    fixture.insert_history(
        &targets[10].script_pubkey,
        ScriptHistory {
            utxos: vec![sample_utxo(3_000_000)],
            ever_spent: false,
            first_spending_txid: None,
            revealed_script_hex: None,
        },
    );
    // P2MR on mainnet: T1 + P2MR_PRE_ACTIVATION_UNSAFE
    fixture.insert_history(
        &targets[11].script_pubkey,
        ScriptHistory {
            utxos: vec![sample_utxo(100_000)],
            ever_spent: false,
            first_spending_txid: None,
            revealed_script_hex: None,
        },
    );
    // Simulate one failed lookup to verify failed_lookups array
    fixture.insert_error(&targets[3].script_pubkey, "simulated RPC timeout");

    let report = run_scan(&targets, &fixture, Network::Bitcoin);

    // Validate JSON schema (design.md §3).
    let json_str = serde_json::to_string_pretty(&report).expect("serialize report.json");
    assert!(
        !json_str.contains("xpub661MyMw"),
        "xpub must never appear in report.json"
    );

    let v: Value = serde_json::from_str(&json_str).expect("valid JSON");
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["network"], "mainnet");
    assert_eq!(v["backend"], "fixture");
    assert!(v["generated_at"].as_str().is_some());
    assert!(v["totals"]["T1"]["sats"].as_u64().unwrap() == 6_850_000);
    assert!(v["totals"]["T2"]["sats"].as_u64().unwrap() == 500_000);
    assert!(v["by_class"]["P2PK_EXPOSED"]["sats"] == 3_000_000);
    assert!(v["by_class"]["P2TR_KEYPATH_EXPOSED"]["sats"] == 2_000_000);
    assert!(v["by_class"]["REUSED_HASH_EXPOSED"]["sats"] == 1_000_000);
    assert!(v["by_class"]["SCRIPT_REVEALED"]["sats"] == 750_000);
    assert!(v["by_class"]["HASH_PROTECTED"]["sats"] == 500_000);
    assert!(v["by_class"]["P2MR"]["sats"] == 100_000);
    assert!(
        v["by_class"].get("EMPTY").is_none(),
        "EMPTY must be excluded from totals"
    );
    assert_eq!(v["failed_lookups"].as_array().unwrap().len(), 1);

    // Check XPUB_SIBLING_EXPOSED propagated to desc-0 sibling item[1].
    assert!(report.items[1]
        .flags
        .contains(&ItemFlag::XpubSiblingExposed));

    // Validate report.md rendering.
    let md = render_markdown(&report);
    assert!(
        !md.contains("xpub661MyMw"),
        "xpub must never appear in report.md"
    );
    assert!(md.contains("Totals by Risk Tier"));
    assert!(md.contains("Top 20 Holdings by Value at Risk"));
    assert!(md.contains("Migration-Priority Guidance"));
    assert!(md.contains("not yet activated on mainnet"));
}

#[test]
fn esplora_privacy_warning_is_emitted() {
    let mut buf = Vec::new();
    emit_privacy_warning(&mut buf);
    let text = String::from_utf8(buf).expect("valid UTF-8");
    assert!(text.contains(ESPLORA_PRIVACY_WARNING));
    assert!(text.to_lowercase().contains("third-party"));
}

#[test]
fn cli_fixture_mode_writes_reports_and_exit_codes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let addr = Address::from_str("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        .unwrap()
        .require_network(Network::Bitcoin)
        .unwrap();
    let addr_file = dir.path().join("addrs.txt");
    std::fs::write(&addr_file, format!("{addr}\n")).unwrap();

    let mut fixture = FixtureBackend::new();
    fixture.insert_history(
        &addr.script_pubkey(),
        ScriptHistory {
            utxos: vec![sample_utxo(42_000)],
            ever_spent: false,
            first_spending_txid: None,
            revealed_script_hex: None,
        },
    );
    let fixture_file = dir.path().join("fixture.json");
    std::fs::write(&fixture_file, serde_json::to_string(&fixture).unwrap()).unwrap();

    let out_dir = dir.path().join("out");
    let status = Command::new(env!("CARGO_BIN_EXE_exposure-scanner"))
        .args([
            "--network",
            "mainnet",
            "--addresses",
            addr_file.to_str().unwrap(),
            "--fixture",
            fixture_file.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
        ])
        .status()
        .expect("run exposure-scanner");
    assert_eq!(status.code(), Some(0));

    let report_json: ExposureReport =
        serde_json::from_str(&std::fs::read_to_string(out_dir.join("report.json")).unwrap())
            .expect("parse report.json");
    assert_eq!(report_json.schema_version, 1);
    assert!(out_dir.join("report.md").exists());

    // Partial failure should return exit code 2.
    let mut partial_fixture = FixtureBackend::new();
    partial_fixture.insert_error(&addr.script_pubkey(), "lookup failed");
    let partial_file = dir.path().join("partial.json");
    std::fs::write(
        &partial_file,
        serde_json::to_string(&partial_fixture).unwrap(),
    )
    .unwrap();
    let partial_status = Command::new(env!("CARGO_BIN_EXE_exposure-scanner"))
        .args([
            "--network",
            "mainnet",
            "--addresses",
            addr_file.to_str().unwrap(),
            "--fixture",
            partial_file.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
        ])
        .status()
        .expect("run exposure-scanner partial");
    assert_eq!(partial_status.code(), Some(2));
}
