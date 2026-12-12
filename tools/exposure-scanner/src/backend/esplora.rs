use std::io::Write;
use std::time::Duration;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::Script;
use reqwest::blocking::Client;
use serde::Deserialize;

use crate::backend::ChainBackend;
use crate::classify::{ScriptHistory, UtxoInfo};
use crate::error::ScannerError;

/// Mandatory stderr privacy warning emitted whenever Esplora mode is active (PRD R2).
pub const ESPLORA_PRIVACY_WARNING: &str = "WARNING: Esplora backend selected. Your addresses/scripthashes are being sent to a third-party server. For offline/private scanning, use local Bitcoin Core JSON-RPC (the default).";

/// Writes the Esplora privacy warning to `writer` (typically `std::io::stderr()`).
pub fn emit_privacy_warning(writer: &mut impl Write) {
    let _ = writeln!(writer, "{ESPLORA_PRIVACY_WARNING}");
}

/// Optional Esplora REST backend (enabled only with `--esplora-url`).
pub struct EsploraBackend {
    base_url: String,
    client: Client,
}

#[derive(Debug, Deserialize)]
struct EsploraUtxo {
    txid: String,
    vout: u32,
    value: u64,
    status: EsploraStatus,
}

#[derive(Debug, Deserialize)]
struct EsploraStatus {
    block_height: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct EsploraTx {
    txid: String,
    vin: Vec<EsploraVin>,
}

#[derive(Debug, Deserialize)]
struct EsploraVin {
    prevout: Option<EsploraPrevout>,
    scriptsig: Option<String>,
    witness: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct EsploraPrevout {
    scriptpubkey: Option<String>,
}

impl EsploraBackend {
    /// Constructs a new Esplora backend targeting `base_url`.
    pub fn new(base_url: impl Into<String>) -> Result<Self, ScannerError> {
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| ScannerError::Backend(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            client,
        })
    }

    /// Computes Electrum/Esplora reversed SHA-256 scripthash hex.
    #[must_use]
    pub fn scripthash_hex(script_pubkey: &Script) -> String {
        let mut bytes = sha256::Hash::hash(script_pubkey.as_bytes()).to_byte_array();
        bytes.reverse();
        hex::encode(bytes)
    }
}

impl ChainBackend for EsploraBackend {
    fn backend_name(&self) -> &'static str {
        "esplora"
    }

    fn lookup_script(&self, script_pubkey: &Script) -> Result<ScriptHistory, ScannerError> {
        let scripthash = Self::scripthash_hex(script_pubkey);
        let spk_hex = hex::encode(script_pubkey.as_bytes());

        let utxo_url = format!("{}/scripthash/{}/utxo", self.base_url, scripthash);
        let utxos_raw: Vec<EsploraUtxo> = self
            .client
            .get(&utxo_url)
            .send()
            .map_err(|e| ScannerError::Backend(format!("esplora utxo request failed: {e}")))?
            .error_for_status()
            .map_err(|e| ScannerError::Backend(format!("esplora utxo status error: {e}")))?
            .json()
            .map_err(|e| ScannerError::Backend(format!("esplora utxo JSON decode failed: {e}")))?;

        let utxos = utxos_raw
            .into_iter()
            .map(|u| UtxoInfo {
                txid: u.txid,
                vout: u.vout,
                value_sats: u.value,
                height: u.status.block_height,
            })
            .collect();

        let txs_url = format!("{}/scripthash/{}/txs", self.base_url, scripthash);
        let txs_raw: Vec<EsploraTx> = self
            .client
            .get(&txs_url)
            .send()
            .map_err(|e| ScannerError::Backend(format!("esplora txs request failed: {e}")))?
            .error_for_status()
            .map_err(|e| ScannerError::Backend(format!("esplora txs status error: {e}")))?
            .json()
            .map_err(|e| ScannerError::Backend(format!("esplora txs JSON decode failed: {e}")))?;

        let mut ever_spent = false;
        let mut first_spending_txid = None;
        let mut revealed_script_hex = None;

        for tx in &txs_raw {
            for vin in &tx.vin {
                let matches_spk = vin
                    .prevout
                    .as_ref()
                    .and_then(|p| p.scriptpubkey.as_deref())
                    .map(|s| s.eq_ignore_ascii_case(&spk_hex))
                    .unwrap_or(false);
                if matches_spk {
                    ever_spent = true;
                    if first_spending_txid.is_none() {
                        first_spending_txid = Some(tx.txid.clone());
                    }
                    if revealed_script_hex.is_none() {
                        if let Some(w) = &vin.witness {
                            if let Some(last) = w.last() {
                                if !last.is_empty() {
                                    revealed_script_hex = Some(last.clone());
                                }
                            }
                        } else if let Some(ss) = &vin.scriptsig {
                            if !ss.is_empty() {
                                revealed_script_hex = Some(ss.clone());
                            }
                        }
                    }
                }
            }
        }

        Ok(ScriptHistory {
            utxos,
            ever_spent,
            first_spending_txid,
            revealed_script_hex,
        })
    }
}
