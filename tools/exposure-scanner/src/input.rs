use std::str::FromStr;

use bitcoin::{Address, Network, PrivateKey, ScriptBuf};
use miniscript::{Descriptor, DescriptorPublicKey};

use crate::classify::OutputKind;
use crate::error::ScannerError;

/// A single resolved scan target ready for backend lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanTarget {
    /// Human-readable address or `raw:<hex>` label for bare scripts (e.g., P2PK).
    pub address: String,
    /// Resolved `scriptPubKey`.
    pub script_pubkey: ScriptBuf,
    /// Output script kind.
    pub output_kind: OutputKind,
    /// Optional index reference into input descriptors (`"desc-0"`, never a raw xpub).
    pub descriptor_ref: Option<String>,
    /// True if this target was derived from an extended public key (`xpub`/`tpub`).
    pub from_xpub: bool,
}

/// Checks whether a line contains private key material (`xprv`, `tprv`, WIF, etc.).
#[must_use]
pub fn contains_private_key_material(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    const FORBIDDEN_PREFIXES: &[&str] = &["xprv", "tprv", "yprv", "zprv", "uprv", "vprv"];
    if FORBIDDEN_PREFIXES.iter().any(|p| trimmed.contains(p)) {
        return true;
    }
    // Check if the token itself parses as a WIF private key.
    PrivateKey::from_str(trimmed).is_ok()
}

/// Parses a newline-delimited list of Bitcoin addresses (or `raw:<script_hex>` entries).
pub fn parse_address_list(
    content: &str,
    network: Network,
) -> Result<Vec<ScanTarget>, ScannerError> {
    let mut targets = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if contains_private_key_material(line) {
            return Err(ScannerError::PrivateKeyRejected { line: line_no });
        }
        if let Some(hex_script) = line.strip_prefix("raw:") {
            let bytes =
                hex::decode(hex_script.trim()).map_err(|e| ScannerError::InvalidAddress {
                    line: line_no,
                    detail: format!("invalid hex script: {e}"),
                })?;
            let script = ScriptBuf::from_bytes(bytes);
            let output_kind = OutputKind::from_script(&script, false);
            targets.push(ScanTarget {
                address: line.to_string(),
                script_pubkey: script,
                output_kind,
                descriptor_ref: None,
                from_xpub: false,
            });
            continue;
        }

        let unchecked = Address::from_str(line).map_err(|e| ScannerError::InvalidAddress {
            line: line_no,
            detail: e.to_string(),
        })?;
        let checked =
            unchecked
                .require_network(network)
                .map_err(|e| ScannerError::InvalidAddress {
                    line: line_no,
                    detail: e.to_string(),
                })?;
        let script = checked.script_pubkey();
        let output_kind = OutputKind::from_script(&script, false);
        targets.push(ScanTarget {
            address: checked.to_string(),
            script_pubkey: script,
            output_kind,
            descriptor_ref: None,
            from_xpub: false,
        });
    }
    Ok(targets)
}

/// Parses and expands a newline-delimited list of output descriptors over `0..range_end`.
///
/// Supported descriptors include `wpkh(...)`, `tr(...)`, `pkh(...)`, `sh(wpkh(...))`,
/// `wsh(multi(...))`, and `pk(...)`. Raw xpubs are never included in errors or `descriptor_ref`.
pub fn parse_descriptors(
    content: &str,
    network: Network,
    range_start: u32,
    range_end: u32,
) -> Result<Vec<ScanTarget>, ScannerError> {
    let mut targets = Vec::new();
    let mut desc_index: usize = 0;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if contains_private_key_material(line) {
            return Err(ScannerError::PrivateKeyRejected { line: line_no });
        }

        let current_ref = format!("desc-{desc_index}");
        let is_sh_wpkh = line.starts_with("sh(wpkh(");
        let from_xpub = line.contains("xpub")
            || line.contains("tpub")
            || line.contains("ypub")
            || line.contains("zpub")
            || line.contains("upub")
            || line.contains("vpub");

        let descriptor = Descriptor::<DescriptorPublicKey>::from_str(line).map_err(|_| {
            // Do not echo the raw descriptor string to avoid logging xpubs.
            ScannerError::InvalidDescriptor {
                index: desc_index,
                detail: "failed to parse output descriptor".to_string(),
            }
        })?;

        let expand_single = |definite: Descriptor<miniscript::DefiniteDescriptorKey>| -> Result<ScanTarget, ScannerError> {
            let script = definite.script_pubkey();
            let output_kind = OutputKind::from_script(&script, is_sh_wpkh);
            let address = match Address::from_script(&script, network) {
                Ok(addr) => addr.to_string(),
                Err(_) => format!("raw:{}", hex::encode(script.as_bytes())),
            };
            Ok(ScanTarget {
                address,
                script_pubkey: script,
                output_kind,
                descriptor_ref: Some(current_ref.clone()),
                from_xpub,
            })
        };

        if descriptor.has_wildcard() {
            if range_end <= range_start {
                return Err(ScannerError::InvalidDescriptor {
                    index: desc_index,
                    detail: "derivation range_end must be greater than range_start".to_string(),
                });
            }
            for child in range_start..range_end {
                let definite = descriptor.at_derivation_index(child).map_err(|_| {
                    ScannerError::InvalidDescriptor {
                        index: desc_index,
                        detail: format!("failed to derive child index {child}"),
                    }
                })?;
                targets.push(expand_single(definite)?);
            }
        } else {
            let definite =
                descriptor
                    .at_derivation_index(0)
                    .map_err(|_| ScannerError::InvalidDescriptor {
                        index: desc_index,
                        detail: "failed to materialize non-wildcard descriptor".to_string(),
                    })?;
            targets.push(expand_single(definite)?);
        }

        desc_index += 1;
    }

    Ok(targets)
}
