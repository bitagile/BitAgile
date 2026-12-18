use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use bitcoin::psbt::Psbt;
use bitcoin::Network;
use exposure_core::{ExposureClass, OutputKind, RiskTier};
use exposure_sweep::{
    build_sweep_psbt, parse_p2mr_destination, reject_secret_material, SweepConfig, SweepError,
    SweepTierFilter, SweepUtxo, DEFAULT_DUST_LIMIT_SATS,
};

// Canonical BitAgile Spec v0.3.1 Signet P2MR address ((0xc0, 0xc8, 0xca) default profile).
const CANONICAL_SIGNET_P2MR: &str =
    "tb1zuvlxrz8mvujdvw7fnhs5x5akp43wrxkhjx3v4qugseratj3d4zwsznm7j5";
const CANONICAL_SIGNET_MERKLE_ROOT: &str =
    "e33e6188fb6724d63bc99de14353b60d62e19ad791a2ca83888647d5ca2da89d";

// Canonical BIP-86 Taproot (Witness v1) address — MUST be rejected as a P2MR destination.
const TAPROOT_V1_ADDR: &str = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";

#[test]
fn parses_canonical_v031_signet_p2mr_address_and_rejects_invalid_destinations() {
    let dest = parse_p2mr_destination(CANONICAL_SIGNET_P2MR, Some(Network::Signet)).unwrap();
    assert_eq!(dest.hrp, "tb");
    assert_eq!(dest.network, Network::Signet);
    assert_eq!(hex::encode(dest.merkle_root), CANONICAL_SIGNET_MERKLE_ROOT);
    assert_eq!(dest.script_pubkey.len(), 34);
    assert_eq!(dest.script_pubkey.as_bytes()[0], 0x52); // OP_2
    assert_eq!(dest.script_pubkey.as_bytes()[1], 0x20); // OP_PUSHBYTES_32
    assert_eq!(
        hex::encode(&dest.script_pubkey.as_bytes()[2..]),
        CANONICAL_SIGNET_MERKLE_ROOT
    );

    // Witness v1 (P2TR) must be rejected.
    assert!(matches!(
        parse_p2mr_destination(TAPROOT_V1_ADDR, Some(Network::Bitcoin)),
        Err(SweepError::InvalidP2mrAddress { .. })
    ));

    // Network mismatch (Signet tb1z address with Mainnet expected).
    assert!(matches!(
        parse_p2mr_destination(CANONICAL_SIGNET_P2MR, Some(Network::Bitcoin)),
        Err(SweepError::NetworkMismatch { .. })
    ));

    // Corrupted checksum must be rejected.
    let mut bad = CANONICAL_SIGNET_P2MR.to_string();
    bad.pop();
    bad.push('q');
    assert!(matches!(
        parse_p2mr_destination(&bad, Some(Network::Signet)),
        Err(SweepError::InvalidP2mrAddress { .. })
    ));
}

#[test]
fn builds_valid_unsigned_psbt_filtering_tier_and_uneconomical_dust() {
    let dest = parse_p2mr_destination(CANONICAL_SIGNET_P2MR, Some(Network::Signet)).unwrap();
    let p2tr_spk = format!("5120{}", "11".repeat(32));
    let p2wpkh_spk = format!("0014{}", "22".repeat(20));

    let utxos = vec![
        // Eligible T1 P2TR input (100,000 sats, 58 vB)
        SweepUtxo {
            txid: "aa".repeat(32),
            vout: 0,
            value_sats: 100_000,
            script_pubkey_hex: p2tr_spk.clone(),
            address: None,
            class: Some(ExposureClass::P2trKeypathExposed),
            tier: Some(RiskTier::T1),
            output_kind: Some(OutputKind::P2tr),
        },
        // Eligible T1 reused P2WPKH input (50,000 sats, 68 vB)
        SweepUtxo {
            txid: "bb".repeat(32),
            vout: 1,
            value_sats: 50_000,
            script_pubkey_hex: p2wpkh_spk.clone(),
            address: None,
            class: Some(ExposureClass::ReusedHashExposed),
            tier: Some(RiskTier::T1),
            output_kind: Some(OutputKind::P2wpkh),
        },
        // Uneconomical T1 P2TR dust (500 sats <= 58 vB * 10 sat/vB = 580 sats) -> skipped
        SweepUtxo {
            txid: "cc".repeat(32),
            vout: 0,
            value_sats: 500,
            script_pubkey_hex: p2tr_spk,
            address: None,
            class: Some(ExposureClass::P2trKeypathExposed),
            tier: Some(RiskTier::T1),
            output_kind: Some(OutputKind::P2tr),
        },
        // T2 hash-protected P2WPKH -> skipped under T1Only filter
        SweepUtxo {
            txid: "dd".repeat(32),
            vout: 2,
            value_sats: 250_000,
            script_pubkey_hex: p2wpkh_spk,
            address: None,
            class: Some(ExposureClass::HashProtected),
            tier: Some(RiskTier::T2),
            output_kind: Some(OutputKind::P2wpkh),
        },
    ];

    let cfg = SweepConfig {
        network: Network::Signet,
        tier_filter: SweepTierFilter::T1Only,
        fee_rate_sat_vb: 10,
        dust_limit_sats: DEFAULT_DUST_LIMIT_SATS,
        allow_mainnet_pre_activation: false,
    };

    let (psbt, summary) = build_sweep_psbt(&utxos, &dest, &cfg).unwrap();
    assert_eq!(summary.selected_inputs, 2);
    assert_eq!(summary.skipped_inputs.len(), 2);
    assert_eq!(summary.total_input_sats, 150_000);
    // vbytes = 11 (overhead) + 58 (P2TR) + 68 (P2WPKH) + 43 (P2MR out) = 180 vB
    assert_eq!(summary.estimated_vbytes, 180);
    assert_eq!(summary.fee_sats, 1_800);
    assert_eq!(summary.output_sats, 148_200);
    assert!(summary.warnings.is_empty());

    // Round-trip BIP-174 Base64 PSBT bytes
    let raw = BASE64_STANDARD.decode(&summary.psbt_base64).unwrap();
    let decoded = Psbt::deserialize(&raw).unwrap();
    assert_eq!(decoded, psbt);
    assert_eq!(decoded.unsigned_tx.input.len(), 2);
    assert_eq!(decoded.unsigned_tx.output.len(), 1);
    assert_eq!(decoded.unsigned_tx.output[0].value.to_sat(), 148_200);
    assert_eq!(
        decoded.unsigned_tx.output[0].script_pubkey,
        dest.script_pubkey
    );
    assert!(decoded.inputs.iter().all(|i| i.witness_utxo.is_some()));
}

#[test]
fn rejects_private_key_material_in_inputs() {
    let fake_xprv = format!("xprv9s21ZrQH143K{}", "a".repeat(95));
    assert!(matches!(
        reject_secret_material(&fake_xprv, "utxos"),
        Err(SweepError::SecretMaterialRejected { .. })
    ));

    let fake_wif = format!("L{}", "1".repeat(51));
    assert!(matches!(
        reject_secret_material(&fake_wif, "utxos"),
        Err(SweepError::SecretMaterialRejected { .. })
    ));
}
