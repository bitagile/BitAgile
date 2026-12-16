use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::seed_lift::SeedLiftJournal;

pub const SEED_ATTEST_SCHEMA: &str = "bitagile.seed-attest.v1";
pub const SEED_ATTEST_TAG: &[u8] = b"BitAgile/SeedAttest/v1";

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

/// Computes Spec 05 §3.2 domain-separated challenge digest:
/// `SHA256(tag_hash || tag_hash || verifier_nonce_32b || issued_at_le64 || expires_at_le64 || SHA256(context_utf8))`
pub fn compute_challenge_digest(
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

/// Parses a BIP-32 derivation path like `m/86'/0'/0'/0/0` (or `h`/`H` hardened markers).
/// Enforces Spec 05 §2 rule 1: at least one hardened step (`>= 0x8000_0000`).
pub fn parse_derivation_path(s: &str) -> Result<Vec<u32>, String> {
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

pub fn format_derivation_path(path: &[u32]) -> String {
    let mut out = String::from("m");
    for &idx in path {
        out.push('/');
        if idx >= 0x8000_0000 {
            out.push_str(&(idx & 0x7fff_ffff).to_string());
            out.push('\'');
        } else {
            out.push_str(&idx.to_string());
        }
    }
    out
}

pub fn parse_hex_32(s: &str, label: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("invalid {label} hex: {e}"))?;
    if raw.len() != 32 {
        return Err(format!(
            "{label} must be exactly 32 bytes (64 hex chars), got {} bytes",
            raw.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn parse_hex_64(s: &str, label: &str) -> Result<[u8; 64], String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("invalid {label} hex: {e}"))?;
    if raw.len() != 64 {
        return Err(format!(
            "{label} must be exactly 64 bytes (128 hex chars), got {} bytes",
            raw.len()
        ));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&raw);
    Ok(out)
}

// --- RFC 4648 standard Base64 (zero extra crate dependencies) ---

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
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

pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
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
        let v0 = decode_val(chunk[0])? as u32;
        let v1 = decode_val(chunk[1])? as u32;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err("invalid base64 padding".to_string());
            }
            out.push(((v0 << 2) | (v1 >> 4)) as u8);
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err("invalid base64 padding".to_string());
            }
            let v2 = decode_val(chunk[2])? as u32;
            out.push(((v0 << 2) | (v1 >> 4)) as u8);
            out.push((((v1 & 0x0f) << 4) | (v2 >> 2)) as u8);
        } else {
            let v2 = decode_val(chunk[2])? as u32;
            let v3 = decode_val(chunk[3])? as u32;
            out.push(((v0 << 2) | (v1 >> 4)) as u8);
            out.push((((v1 & 0x0f) << 4) | (v2 >> 2)) as u8);
            out.push((((v2 & 0x03) << 6) | v3) as u8);
        }
    }
    Ok(out)
}

// --- BIP-350 Bech32m Witness v1 (P2TR) encoding / decoding ---

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc830a3;

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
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

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Result<Vec<u8>, String> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1 << to) - 1;
    let mut out = Vec::new();
    for &val in data {
        let v = val as u32;
        if (v >> from) != 0 {
            return Err("invalid bit group value".to_string());
        }
        acc = (acc << from) | v;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return Err("non-zero padding bits in bech32m data".to_string());
    }
    Ok(out)
}

pub fn network_to_hrp(network: &str) -> Result<&'static str, String> {
    match network {
        "mainnet" | "bitcoin" => Ok("bc"),
        "signet" | "testnet" | "testnet3" | "testnet4" => Ok("tb"),
        "regtest" => Ok("bcrt"),
        other => Err(format!(
            "unsupported network '{other}'; expected mainnet, signet, testnet, or regtest"
        )),
    }
}

pub fn encode_p2tr_address(network: &str, output_key: &[u8; 32]) -> Result<String, String> {
    let hrp = network_to_hrp(network)?;
    let mut data = Vec::with_capacity(1 + 52 + 6);
    data.push(1u8); // Witness v1 (Taproot)
    data.extend_from_slice(&convert_bits(output_key, 8, 5, true)?);

    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ BECH32M_CONST;
    for i in 0..6 {
        data.push(((polymod >> (5 * (5 - i))) & 31) as u8);
    }

    let mut addr = String::with_capacity(hrp.len() + 1 + data.len());
    addr.push_str(hrp);
    addr.push('1');
    for d in data {
        addr.push(BECH32_CHARSET[d as usize] as char);
    }
    Ok(addr)
}

pub fn decode_p2tr_address(addr: &str) -> Result<(String, [u8; 32]), String> {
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
    let prog = convert_bits(&payload[1..], 5, 8, false)?;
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

#[derive(Clone, Debug)]
pub struct VerifyPolicy<'a> {
    pub allowed_image_ids: &'a [(&'a str, [u32; 8])],
    pub now_unix: u64,
    pub expected_nonce: Option<[u8; 32]>,
    pub expected_context: Option<&'a str>,
}

/// Validates envelope metadata, receipt integrity (bytes_len + sha256), and returns
/// `(matched_image_id_words, decoded_receipt_bytes)` ready for `Receipt::verify()`.
pub fn validate_envelope_and_extract_receipt(
    env: &SeedAttestEnvelope,
    policy: &VerifyPolicy<'_>,
) -> Result<([u32; 8], Vec<u8>), String> {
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
    let matched_id = policy
        .allowed_image_ids
        .iter()
        .find(|(hex_id, _)| *hex_id == env.prover_stack.image_id)
        .map(|(_, words)| *words)
        .ok_or_else(|| {
            format!(
                "image_id '{}' is not in verifier allowlist",
                env.prover_stack.image_id
            )
        })?;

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
    Ok((matched_id, raw_receipt))
}

/// Validates Spec 05 §4 steps 4 & 5 against a cryptographically verified journal.
pub fn validate_verified_journal(
    env: &SeedAttestEnvelope,
    journal: &SeedLiftJournal,
    policy: &VerifyPolicy<'_>,
) -> Result<(), String> {
    let stmt_q = parse_hex_32(&env.statement.target_output_key, "statement.target_output_key")?;
    if journal.target_output_key != stmt_q {
        return Err("journal target_output_key does not match statement.target_output_key".to_string());
    }

    let expected_hrp = network_to_hrp(&env.statement.network)?;
    let (addr_hrp, addr_q) = decode_p2tr_address(&env.statement.address)?;
    if addr_hrp != expected_hrp {
        return Err(format!(
            "address HRP '{addr_hrp}' does not match network '{}' (expected '{expected_hrp}')",
            env.statement.network
        ));
    }
    if addr_q != stmt_q {
        return Err("statement.address witness program does not match target_output_key".to_string());
    }

    let stmt_path = parse_derivation_path(&env.statement.derivation_path)?;
    if journal.path != stmt_path {
        return Err(format!(
            "journal path {} does not match statement.derivation_path {}",
            format_derivation_path(&journal.path),
            env.statement.derivation_path
        ));
    }
    if !journal.path.iter().any(|&idx| idx >= 0x8000_0000) {
        return Err("journal derivation path lacks a hardened step".to_string());
    }

    let nonce = parse_hex_32(
        &env.statement.challenge.verifier_nonce,
        "statement.challenge.verifier_nonce",
    )?;
    if let Some(exp_nonce) = policy.expected_nonce {
        if nonce != exp_nonce {
            return Err("verifier_nonce does not match expected nonce".to_string());
        }
    }
    if let Some(exp_ctx) = policy.expected_context {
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
    if policy.now_unix < ch.issued_at_unix {
        return Err(format!(
            "attestation not yet valid: now={} < issued_at={}",
            policy.now_unix, ch.issued_at_unix
        ));
    }
    if policy.now_unix > ch.expires_at_unix {
        return Err(format!(
            "attestation expired: now={} > expires_at={}",
            policy.now_unix, ch.expires_at_unix
        ));
    }

    let expected_digest = compute_challenge_digest(
        &nonce,
        ch.issued_at_unix,
        ch.expires_at_unix,
        &ch.context,
    );
    let stmt_digest = parse_hex_32(&ch.challenge_digest, "statement.challenge.challenge_digest")?;
    if stmt_digest != expected_digest {
        return Err("statement.challenge.challenge_digest does not match recomputed tagged hash".to_string());
    }
    if journal.sighash != expected_digest {
        return Err("journal challenge_digest does not match recomputed challenge digest".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seed_lift::{BIP86_EXPECTED_OUTPUT_Q_HEX, BIP86_PATH};

    // Official BIP-86 first receive address for "abandon ... about", m/86'/0'/0'/0/0
    const BIP86_EXPECTED_ADDR: &str =
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";

    #[test]
    fn bech32m_p2tr_matches_official_bip86_vector() {
        let q = parse_hex_32(BIP86_EXPECTED_OUTPUT_Q_HEX, "q").unwrap();
        let addr = encode_p2tr_address("mainnet", &q).unwrap();
        assert_eq!(addr, BIP86_EXPECTED_ADDR);

        let (hrp, decoded_q) = decode_p2tr_address(&addr).unwrap();
        assert_eq!(hrp, "bc");
        assert_eq!(decoded_q, q);
    }

    #[test]
    fn derivation_path_roundtrip_and_hardened_guard() {
        let parsed = parse_derivation_path("m/86'/0'/0'/0/0").unwrap();
        assert_eq!(parsed, BIP86_PATH);
        assert_eq!(format_derivation_path(&parsed), "m/86'/0'/0'/0/0");

        let parsed_h = parse_derivation_path("m/86h/0H/0'/0/0").unwrap();
        assert_eq!(parsed_h, BIP86_PATH);

        assert!(parse_derivation_path("m/0/1/2").is_err());
    }

    #[test]
    fn base64_roundtrip_and_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");

        let payload: Vec<u8> = (0u8..=255).collect();
        let enc = base64_encode(&payload);
        assert_eq!(base64_decode(&enc).unwrap(), payload);
    }

    #[test]
    fn journal_policy_rejects_expired_wrong_nonce_and_tampered_address() {
        let q = parse_hex_32(BIP86_EXPECTED_OUTPUT_Q_HEX, "q").unwrap();
        let nonce = [0x42u8; 32];
        let issued = 1_797_408_000u64;
        let expires = 1_797_494_400u64;
        let ctx = "bitagile-por:test:2026-12-16";
        let digest = compute_challenge_digest(&nonce, issued, expires, ctx);

        let base_env = SeedAttestEnvelope {
            schema: SEED_ATTEST_SCHEMA.to_string(),
            prover_stack: ProverStackInfo {
                name: "risc0-zkvm".to_string(),
                version: "3.1.0".to_string(),
                proof_kind: "succinct".to_string(),
                image_id: "31ff20e1bf74b01629c55c6b165a2af6539622d68b3c87b049a8a9b459c135b9"
                    .to_string(),
            },
            statement: AttestStatement {
                network: "mainnet".to_string(),
                address: BIP86_EXPECTED_ADDR.to_string(),
                target_output_key: BIP86_EXPECTED_OUTPUT_Q_HEX.to_string(),
                derivation_path: "m/86'/0'/0'/0/0".to_string(),
                challenge: AttestChallenge {
                    verifier_nonce: hex::encode(nonce),
                    issued_at_unix: issued,
                    expires_at_unix: expires,
                    context: ctx.to_string(),
                    challenge_digest: hex::encode(digest),
                },
            },
            receipt: AttestReceipt {
                encoding: "bincode-base64".to_string(),
                bytes_len: 0,
                sha256: String::new(),
                data: String::new(),
            },
        };
        let journal = SeedLiftJournal {
            target_output_key: q,
            sighash: digest,
            path: BIP86_PATH.to_vec(),
        };
        let allow = [(
            "31ff20e1bf74b01629c55c6b165a2af6539622d68b3c87b049a8a9b459c135b9",
            [0u32; 8],
        )];

        // Positive
        let ok_policy = VerifyPolicy {
            allowed_image_ids: &allow,
            now_unix: issued + 60,
            expected_nonce: Some(nonce),
            expected_context: Some(ctx),
        };
        validate_verified_journal(&base_env, &journal, &ok_policy).unwrap();

        // Expired
        let exp_policy = VerifyPolicy {
            now_unix: expires + 1,
            ..ok_policy.clone()
        };
        assert!(validate_verified_journal(&base_env, &journal, &exp_policy).is_err());

        // Wrong nonce
        let bad_nonce_policy = VerifyPolicy {
            expected_nonce: Some([0x99u8; 32]),
            ..ok_policy.clone()
        };
        assert!(validate_verified_journal(&base_env, &journal, &bad_nonce_policy).is_err());

        // Mismatched network HRP
        let mut wrong_net = base_env.clone();
        wrong_net.statement.network = "signet".to_string();
        assert!(validate_verified_journal(&wrong_net, &journal, &ok_policy).is_err());
    }
}
