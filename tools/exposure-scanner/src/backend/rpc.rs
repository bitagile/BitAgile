use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use bitcoin::Script;
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::backend::ChainBackend;
use crate::classify::{ScriptHistory, UtxoInfo};
use crate::error::ScannerError;

/// Bitcoin Core JSON-RPC authentication method.
#[derive(Debug, Clone)]
pub enum RpcAuth {
    /// Cookie file (`user:pass` on a single line).
    CookieFile(std::path::PathBuf),
    /// Explicit username and password.
    UserPass { user: String, password: String },
}

/// Default offline-first Bitcoin Core JSON-RPC backend (`design.md` §1).
///
/// Uses `scantxoutset` for UTXO discovery and a dedicated, temporary watch-only
/// descriptor wallet (`exposure-scan-<timestamp>`) for spend-history checks so
/// that existing user wallets are never modified.
///
/// **Rescan cost note:** importing descriptors with `timestamp = 0` triggers a
/// full blockchain rescan inside the temporary watch-only wallet; on mainnet
/// this can take several minutes depending on disk I/O.
pub struct RpcBackend {
    base_url: String,
    auth_header: String,
    client: Client,
    wallet_name: String,
}

#[derive(Debug, Deserialize)]
struct RpcResponse {
    result: Option<Value>,
    error: Option<RpcErrorObj>,
}

#[derive(Debug, Deserialize)]
struct RpcErrorObj {
    code: i64,
    message: String,
}

impl RpcBackend {
    /// Creates a new Bitcoin Core JSON-RPC backend and initializes a dedicated
    /// blank watch-only descriptor wallet (`exposure-scan-<timestamp>`).
    pub fn connect(base_url: impl Into<String>, auth: RpcAuth) -> Result<Self, ScannerError> {
        let credentials = match auth {
            RpcAuth::CookieFile(path) => read_cookie_file(&path)?,
            RpcAuth::UserPass { user, password } => format!("{user}:{password}"),
        };
        let encoded = base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes());
        let auth_header = format!("Basic {encoded}");
        let client = Client::builder()
            .timeout(Duration::from_secs(300))
            .build()
            .map_err(|e| ScannerError::Backend(format!("failed to build RPC client: {e}")))?;

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let wallet_name = format!("exposure-scan-{ts}");

        let backend = Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            auth_header,
            client,
            wallet_name,
        };

        // Create a dedicated watch-only descriptor wallet; never touch existing wallets.
        let _ = backend.rpc_call(
            None,
            "createwallet",
            json!([backend.wallet_name, true, true, "", false, true, false]),
        )?;

        Ok(backend)
    }

    fn rpc_call(
        &self,
        wallet: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, ScannerError> {
        let url = match wallet {
            Some(w) => format!("{}/wallet/{w}", self.base_url),
            None => self.base_url.clone(),
        };
        let payload = json!({
            "jsonrpc": "1.0",
            "id": "exposure-scanner",
            "method": method,
            "params": params,
        });
        let resp: RpcResponse = self
            .client
            .post(&url)
            .header("Authorization", &self.auth_header)
            .json(&payload)
            .send()
            .map_err(|e| ScannerError::Backend(format!("RPC {method} request failed: {e}")))?
            .json()
            .map_err(|e| ScannerError::Backend(format!("RPC {method} JSON decode failed: {e}")))?;
        if let Some(err) = resp.error {
            return Err(ScannerError::Backend(format!(
                "RPC {method} error {}: {}",
                err.code, err.message
            )));
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }
}

impl Drop for RpcBackend {
    fn drop(&mut self) {
        let _ = self.rpc_call(None, "unloadwallet", json!([self.wallet_name]));
    }
}

fn read_cookie_file(path: &Path) -> Result<String, ScannerError> {
    let content = std::fs::read_to_string(path)?;
    Ok(content.trim().to_string())
}

impl ChainBackend for RpcBackend {
    fn backend_name(&self) -> &'static str {
        "bitcoind-rpc"
    }

    fn lookup_script(&self, script_pubkey: &Script) -> Result<ScriptHistory, ScannerError> {
        let spk_hex = hex::encode(script_pubkey.as_bytes());
        let raw_desc = format!("raw({spk_hex})");

        // 1. Unspent outputs via scantxoutset (fast UTXO set scan).
        let scan_res = self.rpc_call(None, "scantxoutset", json!(["start", [raw_desc.clone()]]))?;
        let mut utxos = Vec::new();
        if let Some(unspents) = scan_res.get("unspents").and_then(Value::as_array) {
            for u in unspents {
                let txid = u
                    .get("txid")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let vout = u.get("vout").and_then(Value::as_u64).unwrap_or(0) as u32;
                let amount_btc = u.get("amount").and_then(Value::as_f64).unwrap_or(0.0);
                let value_sats = (amount_btc * 100_000_000.0).round() as u64;
                let height = u.get("height").and_then(Value::as_u64).map(|h| h as u32);
                utxos.push(UtxoInfo {
                    txid,
                    vout,
                    value_sats,
                    height,
                });
            }
        }

        // 2. Spend history via dedicated watch-only descriptor wallet.
        let desc_info = self.rpc_call(None, "getdescriptorinfo", json!([raw_desc]))?;
        let desc_with_checksum = desc_info
            .get("descriptor")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ScannerError::Backend("getdescriptorinfo missing descriptor field".to_string())
            })?;

        let _ = self.rpc_call(
            Some(&self.wallet_name),
            "importdescriptors",
            json!([{
                "desc": desc_with_checksum,
                "timestamp": 0,
                "watchonly": true
            }]),
        )?;

        let txs = self.rpc_call(
            Some(&self.wallet_name),
            "listtransactions",
            json!(["*", 1000, 0, true]),
        )?;

        let mut ever_spent = false;
        let mut first_spending_txid = None;
        if let Some(arr) = txs.as_array() {
            for tx in arr {
                let cat = tx.get("category").and_then(Value::as_str).unwrap_or("");
                if cat == "send" {
                    ever_spent = true;
                    if first_spending_txid.is_none() {
                        first_spending_txid = tx
                            .get("txid")
                            .and_then(Value::as_str)
                            .map(ToString::to_string);
                    }
                }
            }
        }

        Ok(ScriptHistory {
            utxos,
            ever_spent,
            first_spending_txid,
            revealed_script_hex: None,
        })
    }
}
