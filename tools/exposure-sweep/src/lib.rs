#![forbid(unsafe_code)]

//! BitAgile C3b post-activation migration sweep PSBT builder.
//!
//! Consumes UTXO inventory JSON (zero private keys) and constructs a strictly
//! **unsigned** BIP-174 PSBT sweeping quantum-exposed outputs into a BIP-360
//! Witness v2 P2MR destination (`OP_2 OP_PUSHBYTES_32 <32-byte merkle_root>`).
//!
//! Security boundary: private keys, WIFs, and extended private keys (`xprv`/`tprv`)
//! are rejected everywhere. Signing always happens offline on a hardware wallet or
//! air-gapped signer.

use std::collections::BTreeMap;
use std::str::FromStr;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::psbt::{Input as PsbtInput, Psbt};
use bitcoin::script::PushBytesBuf;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use exposure_core::{ExposureClass, OutputKind, RiskTier};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default dust threshold for the swept P2MR output (in satoshis).
pub const DEFAULT_DUST_LIMIT_SATS: u64 = 546;

/// Default fee rate in satoshis per virtual byte.
pub const DEFAULT_FEE_RATE_SAT_VB: u64 = 10;

/// Transaction overhead (version + segwit marker/flag + varints + locktime), conservatively rounded up.
const TX_OVERHEAD_VBYTES: u64 = 11;

/// P2MR output size: 8-byte value + 1-byte scriptPubKey len + 34-byte `OP_2 <32B>` scriptPubKey = 43 vB.
const P2MR_OUTPUT_VBYTES: u64 = 43;

/// Errors returned by the C3b sweep builder.
#[derive(Debug, Error)]
pub enum SweepError {
    #[error("secret key material rejected ({context}): exposure-sweep builds unsigned PSBTs only")]
    SecretMaterialRejected { context: String },

    #[error("invalid P2MR destination address '{address}': {reason}")]
    InvalidP2mrAddress { address: String, reason: String },

    #[error(
        "destination network mismatch: address HRP '{hrp}' does not match network '{network}'"
    )]
    NetworkMismatch { hrp: String, network: String },

    #[error("invalid UTXO outpoint txid '{txid}': {reason}")]
    InvalidTxid { txid: String, reason: String },

    #[error("invalid scriptPubKey hex '{hex}': {reason}")]
    InvalidScriptHex { hex: String, reason: String },

    #[error("fee rate must be at least 1 sat/vB")]
    InvalidFeeRate,

    #[error("no eligible exposed UTXOs remain after filtering (skipped_tier={skipped_tier}, skipped_uneconomical={skipped_uneconomical})")]
    NoEligibleInputs {
        skipped_tier: usize,
        skipped_uneconomical: usize,
    },

    #[error("swept output amount ({output_sats} sats) is below dust limit ({dust_limit_sats} sats) after fee ({fee_sats} sats)")]
    OutputBelowDust {
        output_sats: u64,
        fee_sats: u64,
        dust_limit_sats: u64,
    },

    #[error("failed to construct BIP-174 PSBT: {0}")]
    PsbtBuild(String),

    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validated BIP-360 Witness v2 P2MR destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2mrDestination {
    pub address: String,
    pub hrp: String,
    pub network: Network,
    pub merkle_root: [u8; 32],
    pub script_pubkey: ScriptBuf,
}

/// A single UTXO candidate for migration sweeping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepUtxo {
    pub txid: String,
    pub vout: u32,
    pub value_sats: u64,
    pub script_pubkey_hex: String,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub class: Option<ExposureClass>,
    #[serde(default)]
    pub tier: Option<RiskTier>,
    #[serde(default)]
    pub output_kind: Option<OutputKind>,
}

/// Wrapper format for standalone UTXO sweep input files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepUtxoFile {
    #[serde(default)]
    pub network: Option<String>,
    pub utxos: Vec<SweepUtxo>,
}

/// Minimum risk tier filter for sweep selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SweepTierFilter {
    /// Only `T1` (critical long-exposure: P2PK, P2TR, reused hash, revealed script).
    T1Only,
    /// `T1` and `T2` (all non-P2MR classical outputs).
    T1AndT2,
    /// Include all non-empty outputs (including `T3` P2MR for key rotation).
    All,
}

impl SweepTierFilter {
    #[must_use]
    pub const fn accepts(self, tier: RiskTier) -> bool {
        match self {
            Self::T1Only => matches!(tier, RiskTier::T1),
            Self::T1AndT2 => matches!(tier, RiskTier::T1 | RiskTier::T2),
            Self::All => !matches!(tier, RiskTier::None),
        }
    }
}

/// Configuration for [`build_sweep_psbt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepConfig {
    pub network: Network,
    pub tier_filter: SweepTierFilter,
    pub fee_rate_sat_vb: u64,
    pub dust_limit_sats: u64,
    pub allow_mainnet_pre_activation: bool,
}

/// Skipped input accounting record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedInput {
    pub txid: String,
    pub vout: u32,
    pub value_sats: u64,
    pub reason: String,
}

/// Complete unsigned sweep PSBT result and audit summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepSummary {
    pub schema: String,
    pub network: String,
    pub destination_p2mr_address: String,
    pub destination_merkle_root_hex: String,
    pub destination_script_pubkey_hex: String,
    pub fee_rate_sat_vb: u64,
    pub estimated_vbytes: u64,
    pub fee_sats: u64,
    pub total_input_sats: u64,
    pub output_sats: u64,
    pub selected_inputs: usize,
    pub skipped_inputs: Vec<SkippedInput>,
    pub by_class_sats: BTreeMap<String, u64>,
    pub psbt_base64: String,
    pub unsigned_tx_hex: String,
    pub unsigned_txid: String,
    pub warnings: Vec<String>,
}

/// Rejects common Bitcoin private-key encodings (xprv/tprv/yprv/zprv/WIF) before parsing.
pub fn reject_secret_material(text: &str, context: &str) -> Result<(), SweepError> {
    for token in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ':' | '{' | '}' | '[' | ']')
    }) {
        let t = token.trim();
        if t.len() < 50 {
            continue;
        }
        let lower = t.to_ascii_lowercase();
        if lower.starts_with("xprv")
            || lower.starts_with("tprv")
            || lower.starts_with("yprv")
            || lower.starts_with("zprv")
            || lower.starts_with("uprv")
            || lower.starts_with("vprv")
        {
            return Err(SweepError::SecretMaterialRejected {
                context: context.to_string(),
            });
        }
        if (t.len() == 51 || t.len() == 52)
            && matches!(t.as_bytes()[0], b'5' | b'K' | b'L' | b'c' | b'9')
            && t.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(SweepError::SecretMaterialRejected {
                context: context.to_string(),
            });
        }
    }
    Ok(())
}

/// Parses a network name (`mainnet`, `signet`, `testnet`, `regtest`).
pub fn parse_network(name: &str) -> Result<Network, SweepError> {
    match name.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "bitcoin" => Ok(Network::Bitcoin),
        "signet" => Ok(Network::Signet),
        "testnet" | "testnet3" | "testnet4" => Ok(Network::Testnet),
        "regtest" => Ok(Network::Regtest),
        other => Err(SweepError::InvalidP2mrAddress {
            address: other.to_string(),
            reason: "unsupported network; expected mainnet, signet, testnet, or regtest"
                .to_string(),
        }),
    }
}

/// Canonical lowercase network string.
#[must_use]
pub const fn network_name(network: Network) -> &'static str {
    match network {
        Network::Bitcoin => "mainnet",
        Network::Signet => "signet",
        Network::Testnet | Network::Testnet4 => "testnet",
        Network::Regtest => "regtest",
    }
}

// --- Pure-Rust BIP-350 Bech32m Witness v2 (BIP-360 P2MR) decoder ---

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc830a3;

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() {
            if (b >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 31);
    }
    out
}

fn convert_bits_5_to_8(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for &val in data {
        let v = u32::from(val);
        if (v >> 5) != 0 {
            return Err("invalid 5-bit group".to_string());
        }
        acc = (acc << 5) | v;
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || ((acc << (8 - bits)) & 0xff) != 0 {
        return Err("non-zero Bech32m padding bits".to_string());
    }
    Ok(out)
}

/// Validates and decodes a BIP-360 Witness v2 P2MR Bech32m address (`bc1z...`, `tb1z...`, `bcrt1z...`).
pub fn parse_p2mr_destination(
    address: &str,
    expected_network: Option<Network>,
) -> Result<P2mrDestination, SweepError> {
    let trimmed = address.trim();
    let has_lower = trimmed.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(SweepError::InvalidP2mrAddress {
            address: trimmed.to_string(),
            reason: "mixed-case Bech32m string".to_string(),
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    let sep = lower
        .rfind('1')
        .ok_or_else(|| SweepError::InvalidP2mrAddress {
            address: trimmed.to_string(),
            reason: "missing Bech32m separator '1'".to_string(),
        })?;
    let hrp = &lower[..sep];
    let data_str = &lower[sep + 1..];
    if hrp.is_empty() || data_str.len() < 7 {
        return Err(SweepError::InvalidP2mrAddress {
            address: trimmed.to_string(),
            reason: "Bech32m address too short".to_string(),
        });
    }

    let mut data = Vec::with_capacity(data_str.len());
    for b in data_str.bytes() {
        let pos = BECH32_CHARSET.iter().position(|&c| c == b).ok_or_else(|| {
            SweepError::InvalidP2mrAddress {
                address: trimmed.to_string(),
                reason: format!("invalid Bech32m character '{}'", b as char),
            }
        })?;
        data.push(pos as u8);
    }

    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(&data);
    if bech32_polymod(&values) != BECH32M_CONST {
        return Err(SweepError::InvalidP2mrAddress {
            address: trimmed.to_string(),
            reason: "invalid Bech32m checksum".to_string(),
        });
    }

    let payload = &data[..data.len() - 6];
    if payload[0] != 2 {
        return Err(SweepError::InvalidP2mrAddress {
            address: trimmed.to_string(),
            reason: format!(
                "expected BIP-360 P2MR witness version 2 ('1z...'), got witness version {}",
                payload[0]
            ),
        });
    }

    let prog =
        convert_bits_5_to_8(&payload[1..]).map_err(|reason| SweepError::InvalidP2mrAddress {
            address: trimmed.to_string(),
            reason,
        })?;
    if prog.len() != 32 {
        return Err(SweepError::InvalidP2mrAddress {
            address: trimmed.to_string(),
            reason: format!(
                "expected 32-byte P2MR Merkle root, got {} bytes",
                prog.len()
            ),
        });
    }

    let mut merkle_root = [0u8; 32];
    merkle_root.copy_from_slice(&prog);

    let inferred_network = match hrp {
        "bc" => Network::Bitcoin,
        "tb" => match expected_network {
            Some(Network::Testnet) => Network::Testnet,
            _ => Network::Signet,
        },
        "bcrt" => Network::Regtest,
        other => {
            return Err(SweepError::InvalidP2mrAddress {
                address: trimmed.to_string(),
                reason: format!("unsupported Bech32m HRP '{other}'"),
            });
        }
    };

    if let Some(exp) = expected_network {
        let hrp_ok = matches!(
            (hrp, exp),
            ("bc", Network::Bitcoin)
                | ("tb", Network::Signet | Network::Testnet | Network::Testnet4)
                | ("bcrt", Network::Regtest)
        );
        if !hrp_ok {
            return Err(SweepError::NetworkMismatch {
                hrp: hrp.to_string(),
                network: network_name(exp).to_string(),
            });
        }
    }

    let mut push = PushBytesBuf::new();
    push.extend_from_slice(&merkle_root)
        .map_err(|e| SweepError::PsbtBuild(e.to_string()))?;
    let script_pubkey = bitcoin::blockdata::script::Builder::new()
        .push_opcode(bitcoin::opcodes::all::OP_PUSHNUM_2)
        .push_slice(push.as_push_bytes())
        .into_script();

    let hrp_owned = hrp.to_string();
    Ok(P2mrDestination {
        address: lower,
        hrp: hrp_owned,
        network: expected_network.unwrap_or(inferred_network),
        merkle_root,
        script_pubkey,
    })
}

/// Conservative signed-input virtual byte estimate per script type (integer-only).
#[must_use]
pub const fn estimate_input_vbytes(kind: OutputKind) -> u64 {
    match kind {
        OutputKind::P2tr => 58,
        OutputKind::P2wpkh => 68,
        OutputKind::P2shP2wpkh => 91,
        OutputKind::P2pk => 114,
        OutputKind::P2pkh => 148,
        OutputKind::P2wsh => 105,
        OutputKind::P2sh => 297,
        OutputKind::P2mr => 150,
        OutputKind::Other => 150,
    }
}

/// Infers `(ExposureClass, RiskTier)` from a [`SweepUtxo`] if omitted in standalone UTXO JSON.
fn resolve_classification(
    utxo: &SweepUtxo,
    kind: OutputKind,
    network: Network,
) -> (ExposureClass, RiskTier) {
    if let (Some(c), Some(t)) = (utxo.class, utxo.tier) {
        return (c, t);
    }
    match kind {
        OutputKind::P2pk => (ExposureClass::P2pkExposed, RiskTier::T1),
        OutputKind::P2tr => (ExposureClass::P2trKeypathExposed, RiskTier::T1),
        OutputKind::P2mr => {
            if network == Network::Bitcoin {
                (ExposureClass::P2mr, RiskTier::T1)
            } else {
                (ExposureClass::P2mr, RiskTier::T3)
            }
        }
        OutputKind::P2pkh
        | OutputKind::P2wpkh
        | OutputKind::P2shP2wpkh
        | OutputKind::P2sh
        | OutputKind::P2wsh
        | OutputKind::Other => (ExposureClass::HashProtected, RiskTier::T2),
    }
}

/// Builds an unsigned BIP-174 PSBT sweeping eligible exposed UTXOs into `dest`.
pub fn build_sweep_psbt(
    utxos: &[SweepUtxo],
    dest: &P2mrDestination,
    cfg: &SweepConfig,
) -> Result<(Psbt, SweepSummary), SweepError> {
    if cfg.fee_rate_sat_vb == 0 {
        return Err(SweepError::InvalidFeeRate);
    }

    let mut warnings = Vec::new();
    if cfg.network == Network::Bitcoin && !cfg.allow_mainnet_pre_activation {
        warnings.push(
            "MAINNET PRE-ACTIVATION NOTICE: BIP-360 P2MR outputs are anyone-can-spend on mainnet until consensus activation (Spec 01). Do not broadcast on mainnet prior to activation."
                .to_string(),
        );
    }

    let mut selected: Vec<(OutPoint, TxOut, ExposureClass, u64)> = Vec::new();
    let mut skipped_inputs = Vec::new();
    let mut skipped_tier = 0usize;
    let mut skipped_uneconomical = 0usize;

    for utxo in utxos {
        let txid = Txid::from_str(utxo.txid.trim()).map_err(|e| SweepError::InvalidTxid {
            txid: utxo.txid.clone(),
            reason: e.to_string(),
        })?;
        let spk_bytes = hex::decode(utxo.script_pubkey_hex.trim()).map_err(|e| {
            SweepError::InvalidScriptHex {
                hex: utxo.script_pubkey_hex.clone(),
                reason: e.to_string(),
            }
        })?;
        let script_pubkey = ScriptBuf::from_bytes(spk_bytes);
        let kind = utxo
            .output_kind
            .unwrap_or_else(|| OutputKind::from_script(&script_pubkey, false));
        let (class, tier) = resolve_classification(utxo, kind, cfg.network);

        if !cfg.tier_filter.accepts(tier) {
            skipped_tier += 1;
            skipped_inputs.push(SkippedInput {
                txid: utxo.txid.clone(),
                vout: utxo.vout,
                value_sats: utxo.value_sats,
                reason: format!("tier {} excluded by filter", tier.as_str()),
            });
            continue;
        }

        let input_vb = estimate_input_vbytes(kind);
        let marginal_fee = input_vb.saturating_mul(cfg.fee_rate_sat_vb);
        if utxo.value_sats <= marginal_fee {
            skipped_uneconomical += 1;
            skipped_inputs.push(SkippedInput {
                txid: utxo.txid.clone(),
                vout: utxo.vout,
                value_sats: utxo.value_sats,
                reason: format!(
                    "uneconomical: value {} sats <= marginal input fee {} sats ({} vB * {} sat/vB)",
                    utxo.value_sats, marginal_fee, input_vb, cfg.fee_rate_sat_vb
                ),
            });
            continue;
        }

        selected.push((
            OutPoint {
                txid,
                vout: utxo.vout,
            },
            TxOut {
                value: Amount::from_sat(utxo.value_sats),
                script_pubkey,
            },
            class,
            input_vb,
        ));
    }

    if selected.is_empty() {
        return Err(SweepError::NoEligibleInputs {
            skipped_tier,
            skipped_uneconomical,
        });
    }

    let total_input_sats: u64 = selected
        .iter()
        .map(|(_, txout, _, _)| txout.value.to_sat())
        .sum();
    let inputs_vbytes: u64 = selected.iter().map(|(_, _, _, vb)| *vb).sum();
    let estimated_vbytes = TX_OVERHEAD_VBYTES
        .saturating_add(inputs_vbytes)
        .saturating_add(P2MR_OUTPUT_VBYTES);
    let fee_sats = estimated_vbytes.saturating_mul(cfg.fee_rate_sat_vb);

    if total_input_sats <= fee_sats {
        return Err(SweepError::OutputBelowDust {
            output_sats: 0,
            fee_sats,
            dust_limit_sats: cfg.dust_limit_sats,
        });
    }
    let output_sats = total_input_sats - fee_sats;
    if output_sats < cfg.dust_limit_sats {
        return Err(SweepError::OutputBelowDust {
            output_sats,
            fee_sats,
            dust_limit_sats: cfg.dust_limit_sats,
        });
    }

    let tx_inputs: Vec<TxIn> = selected
        .iter()
        .map(|(outpoint, _, _, _)| TxIn {
            previous_output: *outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::default(),
        })
        .collect();

    let unsigned_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: tx_inputs,
        output: vec![TxOut {
            value: Amount::from_sat(output_sats),
            script_pubkey: dest.script_pubkey.clone(),
        }],
    };

    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx.clone())
        .map_err(|e| SweepError::PsbtBuild(e.to_string()))?;

    let mut by_class_sats: BTreeMap<String, u64> = BTreeMap::new();
    for (idx, (_, prev_txout, class, _)) in selected.iter().enumerate() {
        psbt.inputs[idx] = PsbtInput {
            witness_utxo: Some(prev_txout.clone()),
            ..PsbtInput::default()
        };
        let entry = by_class_sats.entry(class.as_str().to_string()).or_insert(0);
        *entry = entry.saturating_add(prev_txout.value.to_sat());
    }

    let psbt_bytes = psbt.serialize();
    let psbt_base64 = BASE64_STANDARD.encode(&psbt_bytes);
    let unsigned_tx_hex = serialize_hex(&unsigned_tx);
    let unsigned_txid = unsigned_tx.compute_txid().to_string();

    let summary = SweepSummary {
        schema: "bitagile.sweep-psbt.v1".to_string(),
        network: network_name(cfg.network).to_string(),
        destination_p2mr_address: dest.address.clone(),
        destination_merkle_root_hex: hex::encode(dest.merkle_root),
        destination_script_pubkey_hex: hex::encode(dest.script_pubkey.as_bytes()),
        fee_rate_sat_vb: cfg.fee_rate_sat_vb,
        estimated_vbytes,
        fee_sats,
        total_input_sats,
        output_sats,
        selected_inputs: selected.len(),
        skipped_inputs,
        by_class_sats,
        psbt_base64,
        unsigned_tx_hex,
        unsigned_txid,
        warnings,
    };

    Ok((psbt, summary))
}
