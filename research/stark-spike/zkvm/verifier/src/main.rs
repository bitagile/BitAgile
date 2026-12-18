#![forbid(unsafe_code)]

//! Standalone, prover-free Spec 05 (`bitagile.seed-attest.v1`) verifier CLI.
//!
//! Compiles with `risc0-zkvm` verifier-only features (`default-features = false,
//! features = ["std"]`) — zero Metal/CUDA/prover toolchain or guest ELF build
//! dependencies — and supports optional Spec 05 §4 step 6 live Bitcoin Core
//! JSON-RPC `scantxoutset` UTXO balance verification.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::Parser;
use risc0_zkvm::sha::Digest as Risc0Digest;
use risc0_zkvm::Receipt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SEED_ATTEST_SCHEMA: &str = "bitagile.seed-attest.v1";
pub const SEED_ATTEST_TAG: &[u8] = b"BitAgile/SeedAttest/v1";

/// Canonical RISC Zero 3.1.0 `seed_lift_accel` ImageID (`docs/specs/05-seed-ownership-attestation.md` §4).
pub const CANONICAL_SEED_LIFT_ACCEL_IMAGE_ID: &str =
    "31ff20e1bf74b01629c55c6b165a2af6539622d68b3c87b049a8a9b459c135b9";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedAttestEnvelope {
    pub schema: String,
    pub prover_stack: ProverStackInfo,
    pub statement: AttestStatement,
    pub receipt: AttestReceipt,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProverStackInfo {
    pub name: String,
    pub version: String,
    pub proof_kind: String,
    pub image_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttestStatement {
    pub network: String,
    pub address: String,
    pub target_output_key: String,
    pub derivation_path: String,
    pub challenge: AttestChallenge,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttestChallenge {
    pub verifier_nonce: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub context: String,
    pub challenge_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttestReceipt {
    pub encoding: String,
    pub bytes_len: usize,
    pub sha256: String,
    pub data: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedLiftJournal {
    pub target_output_key: [u8; 32],
    pub sighash: [u8; 32],
    pub path: Vec<u32>,
}

#[derive(Parser, Debug)]
#[command(
    name = "bitagile-verify-attest",
    version,
    about = "Standalone prover-free Spec 05 (bitagile.seed-attest.v1) verifier with optional Bitcoin Core RPC balance check"
)]
struct Cli {
    /// Path to the `bitagile.seed-attest.v1` JSON attestation file
    attestation: PathBuf,

    /// Optional expected 32-byte verifier nonce in hex (64 hex chars)
    #[arg(long)]
    expected_nonce: Option<String>,

    /// Optional expected relying-party context string
    #[arg(long)]
    expected_context: Option<String>,

    /// Override current Unix timestamp (seconds) for deterministic verification
    #[arg(long)]
    now_unix: Option<u64>,

    /// Override allowlisted 32-byte guest ImageID in hex (defaults to canonical seed_lift_accel)
    #[arg(long, default_value = CANONICAL_SEED_LIFT_ACCEL_IMAGE_ID)]
    image_id: String,

    /// Optional local Bitcoin Core JSON-RPC address (host:port, e.g. 127.0.0.1:8332) for Spec 05 §4 step 6 UTXO check
    #[arg(long)]
    rpc_addr: Option<String>,

    /// Bitcoin Core RPC username (or set BITCOIN_RPC_USER env var)
    #[arg(long)]
    rpc_user: Option<String>,

    /// Bitcoin Core RPC password (or set BITCOIN_RPC_PASS env var)
    #[arg(long)]
    rpc_pass: Option<String>,

    /// Path to Bitcoin Core `.cookie` file (user:pass) for RPC auth
    #[arg(long)]
    rpc_cookie: Option<PathBuf>,

    /// Minimum required unspent balance in satoshis when --rpc-addr is supplied
    #[arg(long, default_value_t = 1)]
    min_balance_sats: u64,
}

fn parse_hex_32(s: &str, label: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("invalid {label} hex: {e}"))?;
    if raw.len() != 32 {
        return Err(format!(
            "{label} must be 32 bytes (64 hex chars), got {} bytes",
            raw.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn image_id_from_hex(hex_str: &str) -> Result<Risc0Digest, String> {
    let bytes = parse_hex_32(hex_str, "image-id")?;
    let mut words = [0u32; 8];
    for i in 0..8 {
        words[i] = u32::from_le_bytes(bytes[i * 4..(i + 1) * 4].try_into().unwrap());
    }
    Ok(Risc0Digest::from(words))
}

fn compute_challenge_digest(
    verifier_nonce: &[u8; 32],
    issued_at_unix: u64,
    expires_at_unix: u64,
    context: &str,
) -> [u8; 32] {
    let tag_hash = Sha256::digest(SEED_ATTEST_TAG);
    let context_hash = Sha256::digest(context.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(verifier_nonce);
    hasher.update(issued_at_unix.to_le_bytes());
    hasher.update(expires_at_unix.to_le_bytes());
    hasher.update(context_hash);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn parse_derivation_path(s: &str) -> Result<Vec<u32>, String> {
    let trimmed = s.trim();
    let rest = trimmed
        .strip_prefix("m/")
        .or_else(|| trimmed.strip_prefix("M/"))
        .ok_or_else(|| format!("derivation path must start with 'm/': '{s}'"))?;
    if rest.is_empty() {
        return Err("derivation path cannot be empty".to_string());
    }
    let mut indices = Vec::new();
    for part in rest.split('/') {
        if part.is_empty() {
            return Err(format!("empty component in derivation path: '{s}'"));
        }
        let (num_str, hardened) = if let Some(p) = part.strip_suffix('\'') {
            (p, true)
        } else if let Some(p) = part.strip_suffix('h').or_else(|| part.strip_suffix('H')) {
            (p, true)
        } else {
            (part, false)
        };
        let raw: u32 = num_str
            .parse()
            .map_err(|_| format!("invalid BIP-32 index '{part}' in path '{s}'"))?;
        if raw >= 0x8000_0000 {
            return Err(format!("BIP-32 index overflow in '{part}'"));
        }
        indices.push(if hardened { raw | 0x8000_0000 } else { raw });
    }
    if !indices.iter().any(|&idx| idx >= 0x8000_0000) {
        return Err("derivation path must include at least one hardened step".to_string());
    }
    Ok(indices)
}

fn decode_seed_lift_journal(raw: &[u8]) -> Result<SeedLiftJournal, String> {
    if raw.len() < 68 {
        return Err(format!("seed_lift journal too short: {} bytes", raw.len()));
    }
    let mut target_output_key = [0u8; 32];
    target_output_key.copy_from_slice(&raw[0..32]);
    let mut sighash = [0u8; 32];
    sighash.copy_from_slice(&raw[32..64]);
    let path_len = u32::from_le_bytes(raw[64..68].try_into().unwrap()) as usize;
    let expected_len = 68 + path_len * 4;
    if raw.len() != expected_len {
        return Err(format!(
            "seed_lift journal length mismatch: got {}, expected {} for path_len={}",
            raw.len(),
            expected_len,
            path_len
        ));
    }
    let mut path = Vec::with_capacity(path_len);
    for i in 0..path_len {
        let off = 68 + i * 4;
        path.push(u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()));
    }
    Ok(SeedLiftJournal {
        target_output_key,
        sighash,
        path,
    })
}

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.len() % 4 != 0 {
        return Err(format!("invalid base64 length: {}", bytes.len()));
    }
    let decode_val = |b: u8| -> Result<u8, String> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(format!("invalid base64 byte: 0x{b:02x}")),
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let v0 = u32::from(decode_val(chunk[0])?);
        let v1 = u32::from(decode_val(chunk[1])?);
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err("invalid base64 padding".to_string());
            }
            out.push(((v0 << 2) | (v1 >> 4)) as u8);
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err("invalid base64 padding".to_string());
            }
            let v2 = u32::from(decode_val(chunk[2])?);
            out.push(((v0 << 2) | (v1 >> 4)) as u8);
            out.push((((v1 & 0x0f) << 4) | (v2 >> 2)) as u8);
        } else {
            let v2 = u32::from(decode_val(chunk[2])?);
            let v3 = u32::from(decode_val(chunk[3])?);
            out.push(((v0 << 2) | (v1 >> 4)) as u8);
            out.push((((v1 & 0x0f) << 4) | (v2 >> 2)) as u8);
            out.push((((v2 & 0x03) << 6) | v3) as u8);
        }
    }
    Ok(out)
}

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
            return Err("invalid 5-bit value".to_string());
        }
        acc = (acc << 5) | v;
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || ((acc << (8 - bits)) & 0xff) != 0 {
        return Err("non-zero padding bits in bech32m data".to_string());
    }
    Ok(out)
}

fn network_to_hrp(network: &str) -> Result<&'static str, String> {
    match network {
        "mainnet" | "bitcoin" => Ok("bc"),
        "signet" | "testnet" | "testnet3" | "testnet4" => Ok("tb"),
        "regtest" => Ok("bcrt"),
        other => Err(format!(
            "unsupported network '{other}'; expected mainnet, signet, testnet, or regtest"
        )),
    }
}

fn decode_p2tr_address(addr: &str) -> Result<(String, [u8; 32]), String> {
    let has_lower = addr.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = addr.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err("mixed-case Bech32m address".to_string());
    }
    let lower = addr.to_ascii_lowercase();
    let sep = lower
        .rfind('1')
        .ok_or_else(|| "missing Bech32m separator '1'".to_string())?;
    let hrp = &lower[..sep];
    let data_str = &lower[sep + 1..];
    if hrp.is_empty() || data_str.len() < 7 {
        return Err("Bech32m address too short".to_string());
    }
    let mut data = Vec::with_capacity(data_str.len());
    for b in data_str.bytes() {
        let pos = BECH32_CHARSET
            .iter()
            .position(|&c| c == b)
            .ok_or_else(|| format!("invalid Bech32m character '{}'", b as char))?;
        data.push(pos as u8);
    }
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(&data);
    if bech32_polymod(&values) != BECH32M_CONST {
        return Err("invalid Bech32m checksum".to_string());
    }
    let payload = &data[..data.len() - 6];
    if payload[0] != 1 {
        return Err(format!(
            "expected Taproot witness version 1, got witness version {}",
            payload[0]
        ));
    }
    let prog = convert_bits_5_to_8(&payload[1..])?;
    if prog.len() != 32 {
        return Err(format!(
            "expected 32-byte P2TR witness program, got {} bytes",
            prog.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&prog);
    Ok((hrp.to_string(), out))
}

/// Converts a BTC decimal string (e.g. `"1.25000000"`, `"0"`, `"21000000"`) to exact integer satoshis.
pub fn parse_btc_decimal_to_sats(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') {
        return Err(format!("invalid BTC amount '{s}'"));
    }
    let (whole_str, frac_str) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if frac_str.len() > 8 {
        return Err(format!("BTC amount has > 8 fractional digits: '{s}'"));
    }
    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse()
            .map_err(|_| format!("invalid whole BTC digits in '{s}'"))?
    };
    let mut frac_padded = frac_str.to_string();
    while frac_padded.len() < 8 {
        frac_padded.push('0');
    }
    let frac: u64 = frac_padded
        .parse()
        .map_err(|_| format!("invalid fractional BTC digits in '{s}'"))?;
    whole
        .checked_mul(100_000_000)
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(|| format!("satoshi overflow for '{s}'"))
}

#[derive(Debug, Clone, Serialize)]
pub struct RpcBalanceCheck {
    pub height: u64,
    pub bestblock: String,
    pub unspent_sats: u64,
    pub utxo_count: usize,
}

/// Executes Spec 05 §4 step 6 against a local Bitcoin Core JSON-RPC endpoint (`host:port`) using `scantxoutset`.
pub fn check_bitcoin_rpc_balance(
    rpc_addr: &str,
    auth_user_pass: Option<&str>,
    address: &str,
    min_balance_sats: u64,
) -> Result<RpcBalanceCheck, String> {
    let trimmed = rpc_addr.trim();
    let stripped = trimmed
        .split_once("://")
        .map_or(trimmed, |(_, rest)| rest);
    let (host_port, path) = match stripped.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (stripped, "/".to_string()),
    };

    let body = serde_json::json!({
        "jsonrpc": "1.0",
        "id": "bitagile-spec05",
        "method": "scantxoutset",
        "params": ["start", [format!("addr({address})")]]
    })
    .to_string();

    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(creds) = auth_user_pass {
        req.push_str(&format!(
            "Authorization: Basic {}\r\n",
            base64_encode(creds.as_bytes())
        ));
    }
    req.push_str("\r\n");
    req.push_str(&body);

    let mut stream = TcpStream::connect(host_port)
        .map_err(|e| format!("failed to connect to Bitcoin Core RPC {host_port}: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(120)))
        .map_err(|e| format!("set_read_timeout failed: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .map_err(|e| format!("set_write_timeout failed: {e}"))?;
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("RPC write failed: {e}"))?;

    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|e| format!("RPC read failed: {e}"))?;

    let (headers, resp_body) = response
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from Bitcoin Core RPC".to_string())?;
    let status_line = headers.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") {
        return Err(format!("Bitcoin Core RPC HTTP error: {status_line}"));
    }

    let parsed: serde_json::Value =
        serde_json::from_str(resp_body.trim()).map_err(|e| format!("invalid RPC JSON: {e}"))?;
    if !parsed["error"].is_null() {
        return Err(format!("Bitcoin Core RPC returned error: {}", parsed["error"]));
    }
    let result = &parsed["result"];
    if result["success"].as_bool() != Some(true) {
        return Err("Bitcoin Core scantxoutset did not report success=true".to_string());
    }
    let total_raw = match &result["total_amount"] {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        other => return Err(format!("unexpected scantxoutset total_amount: {other}")),
    };
    let unspent_sats = parse_btc_decimal_to_sats(&total_raw)?;
    if unspent_sats < min_balance_sats {
        return Err(format!(
            "on-chain unspent balance ({unspent_sats} sats) is below required minimum ({min_balance_sats} sats)"
        ));
    }

    Ok(RpcBalanceCheck {
        height: result["height"].as_u64().unwrap_or(0),
        bestblock: result["bestblock"].as_str().unwrap_or("").to_string(),
        unspent_sats,
        utxo_count: result["unspents"].as_array().map_or(0, Vec::len),
    })
}

fn resolve_rpc_auth(cli: &Cli) -> Result<Option<String>, String> {
    if let Some(cookie_path) = &cli.rpc_cookie {
        let content = fs::read_to_string(cookie_path)
            .map_err(|e| format!("failed to read RPC cookie {}: {e}", cookie_path.display()))?;
        return Ok(Some(content.trim().to_string()));
    }
    let user = cli
        .rpc_user
        .clone()
        .or_else(|| std::env::var("BITCOIN_RPC_USER").ok());
    let pass = cli
        .rpc_pass
        .clone()
        .or_else(|| std::env::var("BITCOIN_RPC_PASS").ok());
    match (user, pass) {
        (Some(u), Some(p)) => Ok(Some(format!("{u}:{p}"))),
        _ => Ok(None),
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let raw_json = fs::read_to_string(&cli.attestation)
        .map_err(|e| format!("cannot read {}: {e}", cli.attestation.display()))?;
    let env: SeedAttestEnvelope =
        serde_json::from_str(&raw_json).map_err(|e| format!("invalid JSON envelope: {e}"))?;

    let expected_image_id_hex = cli.image_id.trim().to_ascii_lowercase();
    let expected_image_id = image_id_from_hex(&expected_image_id_hex)?;

    let expected_nonce = match cli.expected_nonce.as_deref() {
        Some(h) => Some(parse_hex_32(h, "expected-nonce")?),
        None => None,
    };
    let now_unix = cli.now_unix.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before unix epoch")
            .as_secs()
    });

    let t0 = Instant::now();

    if env.schema != SEED_ATTEST_SCHEMA {
        return Err(format!(
            "unsupported schema '{}'; expected '{SEED_ATTEST_SCHEMA}'",
            env.schema
        ));
    }
    if env.prover_stack.name != "risc0-zkvm" || env.prover_stack.proof_kind != "succinct" {
        return Err(format!(
            "unsupported prover_stack ({}, {}); expected (risc0-zkvm, succinct)",
            env.prover_stack.name, env.prover_stack.proof_kind
        ));
    }
    if env.prover_stack.image_id.to_ascii_lowercase() != expected_image_id_hex {
        return Err(format!(
            "image_id '{}' does not match allowlisted '{}'",
            env.prover_stack.image_id, expected_image_id_hex
        ));
    }

    if env.receipt.encoding != "bincode-base64" {
        return Err(format!(
            "unsupported receipt encoding '{}'; expected 'bincode-base64'",
            env.receipt.encoding
        ));
    }
    let raw_receipt = base64_decode(&env.receipt.data)?;
    if raw_receipt.len() != env.receipt.bytes_len {
        return Err(format!(
            "receipt bytes_len mismatch: header says {}, decoded {} bytes",
            env.receipt.bytes_len,
            raw_receipt.len()
        ));
    }
    let actual_sha = hex::encode(Sha256::digest(&raw_receipt));
    if actual_sha != env.receipt.sha256 {
        return Err(format!(
            "receipt sha256 mismatch: expected {}, got {}",
            env.receipt.sha256, actual_sha
        ));
    }
    let rec: Receipt =
        bincode::deserialize(&raw_receipt).map_err(|e| format!("receipt deserialize error: {e}"))?;

    rec.verify(expected_image_id)
        .map_err(|e| format!("receipt cryptographic verification failed: {e}"))?;

    let journal = decode_seed_lift_journal(&rec.journal.bytes)?;
    let stmt_q = parse_hex_32(&env.statement.target_output_key, "statement.target_output_key")?;
    if journal.target_output_key != stmt_q {
        return Err("journal target_output_key mismatch".to_string());
    }
    let expected_hrp = network_to_hrp(&env.statement.network)?;
    let (addr_hrp, addr_q) = decode_p2tr_address(&env.statement.address)?;
    if addr_hrp != expected_hrp || addr_q != stmt_q {
        return Err("statement.address does not match network/target_output_key".to_string());
    }
    let stmt_path = parse_derivation_path(&env.statement.derivation_path)?;
    if journal.path != stmt_path {
        return Err("journal derivation path mismatch".to_string());
    }
    let nonce = parse_hex_32(
        &env.statement.challenge.verifier_nonce,
        "statement.challenge.verifier_nonce",
    )?;
    if let Some(exp_n) = expected_nonce {
        if nonce != exp_n {
            return Err("verifier_nonce does not match expected nonce".to_string());
        }
    }
    if let Some(exp_ctx) = cli.expected_context.as_deref() {
        if env.statement.challenge.context != exp_ctx {
            return Err(format!(
                "challenge context '{}' does not match expected '{exp_ctx}'",
                env.statement.challenge.context
            ));
        }
    }
    let ch = &env.statement.challenge;
    if ch.issued_at_unix > ch.expires_at_unix {
        return Err("challenge issued_at_unix > expires_at_unix".to_string());
    }
    if now_unix < ch.issued_at_unix || now_unix > ch.expires_at_unix {
        return Err(format!(
            "attestation outside validity window [{}, {}] at now={now_unix}",
            ch.issued_at_unix, ch.expires_at_unix
        ));
    }
    let expected_digest = compute_challenge_digest(
        &nonce,
        ch.issued_at_unix,
        ch.expires_at_unix,
        &ch.context,
    );
    let stmt_digest = parse_hex_32(&ch.challenge_digest, "statement.challenge.challenge_digest")?;
    if stmt_digest != expected_digest || journal.sighash != expected_digest {
        return Err("challenge_digest mismatch".to_string());
    }

    let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let rpc_check = if let Some(rpc_addr) = cli.rpc_addr.as_deref() {
        let auth = resolve_rpc_auth(&cli)?;
        Some(check_bitcoin_rpc_balance(
            rpc_addr,
            auth.as_deref(),
            &env.statement.address,
            cli.min_balance_sats,
        )?)
    } else {
        None
    };

    let verdict = serde_json::json!({
        "status": "VALID",
        "verifier": "bitagile-verify-attest (standalone, prover-free)",
        "schema": env.schema,
        "network": env.statement.network,
        "address": env.statement.address,
        "target_output_key": env.statement.target_output_key,
        "derivation_path": env.statement.derivation_path,
        "challenge_digest": env.statement.challenge.challenge_digest,
        "image_id": env.prover_stack.image_id,
        "receipt_bytes": env.receipt.bytes_len,
        "receipt_sha256": env.receipt.sha256,
        "verify_ms": verify_ms,
        "rpc_balance_check": rpc_check,
    });
    println!("{}", serde_json::to_string_pretty(&verdict).unwrap());
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("VERIFY_ATTEST_FAILED: {err}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn spawn_mock_rpc(status: &'static str, body: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        addr.to_string()
    }

    #[test]
    fn btc_decimal_to_sats_is_exact() {
        assert_eq!(parse_btc_decimal_to_sats("0").unwrap(), 0);
        assert_eq!(parse_btc_decimal_to_sats("0.00000001").unwrap(), 1);
        assert_eq!(parse_btc_decimal_to_sats("1.25").unwrap(), 125_000_000);
        assert_eq!(
            parse_btc_decimal_to_sats("21000000").unwrap(),
            2_100_000_000_000_000
        );
        assert!(parse_btc_decimal_to_sats("-0.1").is_err());
        assert!(parse_btc_decimal_to_sats("0.000000001").is_err());
    }

    #[test]
    fn rpc_balance_check_passes_when_balance_meets_minimum() {
        let body = serde_json::json!({
            "result": {
                "success": true,
                "height": 900000,
                "bestblock": "0000000000000000000123456789abcdef",
                "total_amount": 1.5,
                "unspents": [{"txid": "aa", "vout": 0, "amount": 1.5}]
            },
            "error": null,
            "id": "bitagile-spec05"
        })
        .to_string();
        let addr = spawn_mock_rpc("200 OK", body);
        let check = check_bitcoin_rpc_balance(
            &addr,
            Some("user:pass"),
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
            100_000_000,
        )
        .unwrap();
        assert_eq!(check.height, 900_000);
        assert_eq!(check.unspent_sats, 150_000_000);
        assert_eq!(check.utxo_count, 1);
    }

    #[test]
    fn rpc_balance_check_rejects_insufficient_balance_and_http_401() {
        let low_body = serde_json::json!({
            "result": {
                "success": true,
                "height": 900000,
                "bestblock": "00",
                "total_amount": 0.0001,
                "unspents": []
            },
            "error": null,
            "id": "bitagile-spec05"
        })
        .to_string();
        let addr1 = spawn_mock_rpc("200 OK", low_body);
        assert!(check_bitcoin_rpc_balance(
            &addr1,
            None,
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
            50_000
        )
        .is_err());

        let addr2 = spawn_mock_rpc("401 Unauthorized", "{}".to_string());
        assert!(check_bitcoin_rpc_balance(
            &addr2,
            Some("bad:creds"),
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
            1
        )
        .is_err());
    }
}
