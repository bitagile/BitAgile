use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use base64::Engine;
use bitcoin::{BlockHash, ScriptBuf};
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::dataset::ExpectedTxOutSetInfo;
use crate::error::PipelineError;
use crate::history::{BlockHistorySource, BlockSpendData};

/// Authentication mode for Bitcoin Core JSON-RPC.
#[derive(Debug, Clone)]
pub enum RpcAuth {
    None,
    UserPass(String, String),
    CookieFile(PathBuf),
}

impl RpcAuth {
    fn header_value(&self) -> Result<Option<String>, PipelineError> {
        match self {
            Self::None => Ok(None),
            Self::UserPass(u, p) => {
                let token = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
                Ok(Some(format!("Basic {token}")))
            }
            Self::CookieFile(path) => {
                let raw = fs::read_to_string(path).map_err(|e| {
                    PipelineError::Config(format!(
                        "unable to read RPC cookie {}: {e}",
                        path.display()
                    ))
                })?;
                let token = base64::engine::general_purpose::STANDARD.encode(raw.trim());
                Ok(Some(format!("Basic {token}")))
            }
        }
    }
}

/// Thread-safe blocking JSON-RPC client for Bitcoin Core (`26.0`–`29.x`).
#[derive(Debug, Clone)]
pub struct BitcoinCoreRpc {
    url: String,
    auth: RpcAuth,
    client: Client,
}

#[derive(Debug, Deserialize)]
struct RpcEnvelope {
    result: Option<Value>,
    error: Option<Value>,
}

/// Summary returned by `dumptxoutset`.
#[derive(Debug, Clone)]
pub struct DumpTxOutSetResult {
    pub base_height: u32,
    pub base_hash: BlockHash,
    pub coins_written: u64,
    pub path: PathBuf,
}

/// Block header metadata at target height `H`.
#[derive(Debug, Clone)]
pub struct ChainBlockMeta {
    pub chain: String,
    pub height: u32,
    pub hash: BlockHash,
    pub time: u64,
    pub core_version: String,
}

impl BitcoinCoreRpc {
    /// Creates a new JSON-RPC client with no read timeout so multi-minute `dumptxoutset`
    /// and `gettxoutsetinfo` calls never time out mid-dump.
    pub fn new(url: String, auth: RpcAuth) -> Result<Self, PipelineError> {
        let client = Client::builder()
            .timeout(None)
            .build()
            .map_err(|e| PipelineError::Rpc(format!("failed to build HTTP client: {e}")))?;
        Ok(Self { url, auth, client })
    }

    /// Invokes a JSON-RPC method on `bitcoind`.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, PipelineError> {
        let payload = json!({
            "jsonrpc": "1.0",
            "id": "exposure-pipeline",
            "method": method,
            "params": params,
        });

        let mut req = self.client.post(&self.url).json(&payload);
        if let Some(auth_hdr) = self.auth.header_value()? {
            req = req.header("Authorization", auth_hdr);
        }

        let resp = req
            .send()
            .map_err(|e| PipelineError::Rpc(format!("RPC {method} transport failure: {e}")))?;
        let text = resp
            .text()
            .map_err(|e| PipelineError::Rpc(format!("RPC {method} read body failure: {e}")))?;

        let env: RpcEnvelope = serde_json::from_str(&text)
            .map_err(|e| PipelineError::Rpc(format!("RPC {method} invalid JSON '{text}': {e}")))?;
        if let Some(err) = env.error {
            if !err.is_null() {
                return Err(PipelineError::Rpc(format!(
                    "RPC {method} returned error: {err}"
                )));
            }
        }
        env.result
            .ok_or_else(|| PipelineError::Rpc(format!("RPC {method} returned null result")))
    }

    /// Queries current active chain tip height (`getblockcount`).
    pub fn get_block_count(&self) -> Result<u32, PipelineError> {
        let v = self.call("getblockcount", json!([]))?;
        v.as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| PipelineError::Rpc(format!("invalid getblockcount: {v}")))
    }

    /// Queries block hash at `height` (`getblockhash`).
    pub fn get_block_hash(&self, height: u32) -> Result<BlockHash, PipelineError> {
        let v = self.call("getblockhash", json!([height]))?;
        let hex_str = v
            .as_str()
            .ok_or_else(|| PipelineError::Rpc(format!("invalid getblockhash response: {v}")))?;
        BlockHash::from_str(hex_str)
            .map_err(|e| PipelineError::Rpc(format!("invalid BlockHash '{hex_str}': {e}")))
    }

    /// Queries chain name (`main`/`test`/`testnet4`/`signet`/`regtest`), block header time, and Core subversion.
    pub fn get_chain_block_meta(&self, height: u32) -> Result<ChainBlockMeta, PipelineError> {
        let chain_info = self.call("getblockchaininfo", json!([]))?;
        if chain_info
            .get("pruned")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(PipelineError::Config(
                "node is pruned; Stage 3 requires an unpruned node for getblock verbosity=3 (txindex is not needed)"
                    .to_string(),
            ));
        }
        let chain = chain_info
            .get("chain")
            .and_then(Value::as_str)
            .unwrap_or("main")
            .to_string();

        let net_info = self.call("getnetworkinfo", json!([]))?;
        let subversion = net_info
            .get("subversion")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .trim_matches('/')
            .to_string();

        let hash = self.get_block_hash(height)?;
        let hdr = self.call("getblockheader", json!([hash.to_string(), true]))?;
        let time = hdr
            .get("time")
            .and_then(Value::as_u64)
            .ok_or_else(|| PipelineError::Rpc(format!("missing block time in header: {hdr}")))?;

        Ok(ChainBlockMeta {
            chain,
            height,
            hash,
            time,
            core_version: subversion,
        })
    }

    /// Calls `dumptxoutset` into `target_path` at `requested_height` (using `"latest"` if at tip,
    /// or `"rollback"` with `{"rollback": H}` on Bitcoin Core 26.0–29.x when `H < tip`).
    pub fn dump_txout_set(
        &self,
        target_path: &Path,
        requested_height: Option<u32>,
    ) -> Result<DumpTxOutSetResult, PipelineError> {
        if target_path.exists() {
            fs::remove_file(target_path)?;
        }
        let path_str = target_path
            .to_str()
            .ok_or_else(|| PipelineError::Config("non-UTF8 snapshot path".to_string()))?;
        let tip = self.get_block_count()?;

        let res = match requested_height {
            None => self.call("dumptxoutset", json!([path_str, "latest"]))?,
            Some(h) if h == tip => self.call("dumptxoutset", json!([path_str, "latest"]))?,
            Some(h) if h < tip => self.call(
                "dumptxoutset",
                json!([path_str, "rollback", { "rollback": h }]),
            )?,
            Some(h) => {
                return Err(PipelineError::Config(format!(
                    "requested height {h} exceeds node tip {tip}"
                )));
            }
        };

        let base_height = res
            .get("base_height")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| {
                PipelineError::Rpc(format!("missing base_height in dumptxoutset: {res}"))
            })?;
        let base_hash_str = res
            .get("base_hash")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                PipelineError::Rpc(format!("missing base_hash in dumptxoutset: {res}"))
            })?;
        let base_hash = BlockHash::from_str(base_hash_str)
            .map_err(|e| PipelineError::Rpc(format!("invalid base_hash: {e}")))?;
        let coins_written = res
            .get("coins_written")
            .and_then(Value::as_u64)
            .ok_or_else(|| PipelineError::Rpc(format!("missing coins_written: {res}")))?;
        let written_path = res
            .get("path")
            .and_then(Value::as_str)
            .map_or_else(|| target_path.to_path_buf(), PathBuf::from);

        Ok(DumpTxOutSetResult {
            base_height,
            base_hash,
            coins_written,
            path: written_path,
        })
    }

    /// Calls `gettxoutsetinfo("none", height)` (falling back to tip `gettxoutsetinfo("none")` if
    /// `hash_or_height` is unsupported on the connected Core build and `bestblock` matches `getblockhash(H)`).
    pub fn get_expected_txoutset_info(
        &self,
        height: u32,
    ) -> Result<ExpectedTxOutSetInfo, PipelineError> {
        let expected_hash = self.get_block_hash(height)?;
        let info = match self.call("gettxoutsetinfo", json!(["none", height])) {
            Ok(v) => v,
            Err(_) => self.call("gettxoutsetinfo", json!(["none"]))?,
        };

        let bestblock_str = info
            .get("bestblock")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                PipelineError::Rpc(format!("missing bestblock in gettxoutsetinfo: {info}"))
            })?;
        let bestblock = BlockHash::from_str(bestblock_str)
            .map_err(|e| PipelineError::Rpc(format!("invalid bestblock hash: {e}")))?;
        if bestblock != expected_hash {
            return Err(PipelineError::ValidationMismatch(format!(
                "gettxoutsetinfo bestblock {bestblock} != getblockhash({height}) {expected_hash} (tip moved during dump)"
            )));
        }

        let txouts = info.get("txouts").and_then(Value::as_u64).ok_or_else(|| {
            PipelineError::Rpc(format!("missing txouts in gettxoutsetinfo: {info}"))
        })?;
        let total_amount_val = info.get("total_amount").ok_or_else(|| {
            PipelineError::Rpc(format!("missing total_amount in gettxoutsetinfo: {info}"))
        })?;
        let total_amount_sats = parse_btc_value_to_sats(total_amount_val)?;

        Ok(ExpectedTxOutSetInfo {
            height,
            block_hash: expected_hash,
            txouts,
            total_amount_sats,
        })
    }
}

impl BlockHistorySource for BitcoinCoreRpc {
    fn fetch_block_spends(&self, height: u32) -> Result<BlockSpendData, PipelineError> {
        let hash = self.get_block_hash(height)?;
        let blk = self.call("getblock", json!([hash.to_string(), 3]))?;
        let block_time = blk
            .get("time")
            .and_then(Value::as_i64)
            .ok_or_else(|| PipelineError::Rpc(format!("missing block time at height {height}")))?;

        let mut spent_prevout_scripts = Vec::new();
        if let Some(txs) = blk.get("tx").and_then(Value::as_array) {
            for tx in txs {
                let Some(vins) = tx.get("vin").and_then(Value::as_array) else {
                    continue;
                };
                for vin in vins {
                    if vin.get("coinbase").is_some() {
                        continue;
                    }
                    let prev_hex = vin
                        .get("prevout")
                        .and_then(|p| p.get("scriptPubKey"))
                        .and_then(|s| s.get("hex"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            PipelineError::Rpc(format!(
                                "missing prevout.scriptPubKey.hex in getblock verbosity=3 at height {height}"
                            ))
                        })?;
                    let bytes = hex::decode(prev_hex)?;
                    spent_prevout_scripts.push(ScriptBuf::from_bytes(bytes));
                }
            }
        }

        Ok(BlockSpendData {
            block_time,
            spent_prevout_scripts,
        })
    }
}

/// Converts a Bitcoin Core JSON `total_amount` (either string or JSON number with up to 8 decimal places)
/// into exact satoshis without `f64` rounding error.
pub fn parse_btc_value_to_sats(val: &Value) -> Result<u64, PipelineError> {
    let raw_text = match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => {
            return Err(PipelineError::Rpc(format!(
                "expected BTC amount string or number, got {val}"
            )));
        }
    };
    parse_btc_decimal_str_to_sats(&raw_text)
}

/// Exact fixed-point parser for non-negative BTC decimal or scientific-notation strings
/// (`"19800123.45678901"`, `"0.00000001"`, `"1e-8"` -> satoshis) using pure integer math.
pub fn parse_btc_decimal_str_to_sats(s: &str) -> Result<u64, PipelineError> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(PipelineError::Rpc(format!(
            "invalid BTC decimal amount '{s}'"
        )));
    }
    let trimmed = trimmed.strip_prefix('+').unwrap_or(trimmed);

    let (mantissa, exp): (&str, i32) = if let Some((m, e_str)) = trimmed.split_once(['e', 'E']) {
        let parsed_exp: i32 = e_str
            .parse()
            .map_err(|e| PipelineError::Rpc(format!("invalid exponent in '{s}': {e}")))?;
        (m, parsed_exp)
    } else {
        (trimmed, 0)
    };

    let (whole_str, frac_str) = match mantissa.split_once('.') {
        Some((w, f)) => (w, f),
        None => (mantissa, ""),
    };

    if whole_str.is_empty() && frac_str.is_empty() {
        return Err(PipelineError::Rpc(format!("empty mantissa in '{s}'")));
    }
    if !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(PipelineError::Rpc(format!(
            "non-digit character in BTC amount '{s}'"
        )));
    }

    let mut digits = String::with_capacity(whole_str.len() + frac_str.len());
    digits.push_str(whole_str);
    digits.push_str(frac_str);
    let digits_trimmed = digits.trim_start_matches('0');
    if digits_trimmed.is_empty() {
        return Ok(0);
    }

    let base_val: u128 = digits_trimmed
        .parse()
        .map_err(|e| PipelineError::Rpc(format!("overflow parsing mantissa '{s}': {e}")))?;
    let frac_len = i32::try_from(frac_str.len())
        .map_err(|_| PipelineError::Rpc(format!("fractional length overflow in '{s}'")))?;

    let shift = 8i32
        .checked_add(exp)
        .and_then(|v| v.checked_sub(frac_len))
        .ok_or_else(|| PipelineError::Rpc(format!("exponent out of range in '{s}'")))?;

    let sats_u128 = if shift >= 0 {
        let pow = u32::try_from(shift).unwrap();
        if pow > 30 {
            return Err(PipelineError::Rpc(format!(
                "BTC amount '{s}' overflows u64 sats"
            )));
        }
        let factor = 10u128.pow(pow);
        base_val
            .checked_mul(factor)
            .ok_or_else(|| PipelineError::Rpc(format!("BTC amount '{s}' overflows u128")))?
    } else {
        let div_pow = u32::try_from(-shift).unwrap();
        if div_pow > 38 {
            return Err(PipelineError::Rpc(format!(
                "BTC amount '{s}' has more than 8 decimal places"
            )));
        }
        let divisor = 10u128.pow(div_pow);
        if !base_val.is_multiple_of(divisor) {
            return Err(PipelineError::Rpc(format!(
                "BTC amount '{s}' has sub-satoshi precision (> 8 decimal places)"
            )));
        }
        base_val / divisor
    };

    u64::try_from(sats_u128)
        .map_err(|_| PipelineError::Rpc(format!("BTC amount '{s}' overflows u64 sats")))
}
