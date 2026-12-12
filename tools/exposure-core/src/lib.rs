#![forbid(unsafe_code)]

//! Pure, I/O-free Bitcoin quantum public-key exposure classification shared by
//! `exposure-scanner` (Track M / C3a) and `exposure-pipeline` (Track D1).

use bitcoin::{Network, Script, ScriptBuf, WitnessVersion};
use serde::{Deserialize, Serialize};

/// Supported Bitcoin output script kinds used by descriptor/address scanning (`exposure-scanner`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OutputKind {
    /// Bare pay-to-public-key (`<pk> OP_CHECKSIG`).
    P2pk,
    /// Pay-to-Taproot (Witness v1, 32-byte tweaked output key).
    P2tr,
    /// Legacy pay-to-public-key-hash.
    P2pkh,
    /// Native SegWit v0 pay-to-witness-public-key-hash.
    P2wpkh,
    /// Nested SegWit P2SH-P2WPKH.
    P2shP2wpkh,
    /// Pay-to-script-hash (e.g., multisig).
    P2sh,
    /// Native SegWit v0 pay-to-witness-script-hash (e.g., multisig).
    P2wsh,
    /// Witness v2 Pay-to-Merkle-Root (BIP-360 / BitAgile P2MR).
    P2mr,
    /// Unrecognized or non-standard script.
    Other,
}

impl OutputKind {
    /// Classifies a `Script` into its [`OutputKind`].
    ///
    /// When `is_sh_wpkh_hint` is `true` (known from a `sh(wpkh(...))` descriptor
    /// or revealed P2SH redeem script), a P2SH script is refined to [`OutputKind::P2shP2wpkh`].
    #[must_use]
    pub fn from_script(script: &Script, is_sh_wpkh_hint: bool) -> Self {
        if script.is_p2pk() {
            Self::P2pk
        } else if script.is_p2tr() {
            Self::P2tr
        } else if script.is_p2pkh() {
            Self::P2pkh
        } else if script.is_p2wpkh() {
            Self::P2wpkh
        } else if script.is_p2sh() {
            if is_sh_wpkh_hint {
                Self::P2shP2wpkh
            } else {
                Self::P2sh
            }
        } else if script.is_p2wsh() {
            Self::P2wsh
        } else if is_witness_v2_p2mr(script) {
            Self::P2mr
        } else {
            Self::Other
        }
    }
}

/// Canonical script output type buckets for full-chain UTXO aggregation (`dataset.v1.schema.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OutputType {
    #[serde(rename = "p2pk")]
    P2pk,
    #[serde(rename = "p2pkh")]
    P2pkh,
    #[serde(rename = "p2sh")]
    P2sh,
    #[serde(rename = "p2wpkh")]
    P2wpkh,
    #[serde(rename = "p2wsh")]
    P2wsh,
    #[serde(rename = "p2tr")]
    P2tr,
    #[serde(rename = "witness_v2")]
    WitnessV2,
    #[serde(rename = "nonstandard")]
    Nonstandard,
    #[serde(rename = "op_return")]
    OpReturn,
}

impl OutputType {
    /// All canonical output types in deterministic schema order.
    pub const ALL: [Self; 9] = [
        Self::P2pk,
        Self::P2pkh,
        Self::P2sh,
        Self::P2wpkh,
        Self::P2wsh,
        Self::P2tr,
        Self::WitnessV2,
        Self::Nonstandard,
        Self::OpReturn,
    ];

    /// Classifies a raw `scriptPubKey` into its canonical dataset [`OutputType`].
    #[must_use]
    pub fn from_script(script: &Script) -> Self {
        if script.is_op_return() {
            Self::OpReturn
        } else if script.is_p2pk() {
            Self::P2pk
        } else if script.is_p2pkh() {
            Self::P2pkh
        } else if script.is_p2sh() {
            Self::P2sh
        } else if script.is_p2wpkh() {
            Self::P2wpkh
        } else if script.is_p2wsh() {
            Self::P2wsh
        } else if script.is_p2tr() {
            Self::P2tr
        } else if is_witness_v2_p2mr(script) {
            Self::WitnessV2
        } else {
            Self::Nonstandard
        }
    }

    /// Canonical lowercase key matching `dataset.v1.schema.json` `by_output_type`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P2pk => "p2pk",
            Self::P2pkh => "p2pkh",
            Self::P2sh => "p2sh",
            Self::P2wpkh => "p2wpkh",
            Self::P2wsh => "p2wsh",
            Self::P2tr => "p2tr",
            Self::WitnessV2 => "witness_v2",
            Self::Nonstandard => "nonstandard",
            Self::OpReturn => "op_return",
        }
    }
}

/// Returns `true` for 34-byte Witness v2 (`OP_2 OP_PUSHBYTES_32 <32-byte root>`) programs.
#[must_use]
pub fn is_witness_v2_p2mr(script: &Script) -> bool {
    script.witness_version() == Some(WitnessVersion::V2) && script.len() == 34
}

/// Exposure class per Track M `design.md` §2 and Track D1 `design.md` §4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ExposureClass {
    #[serde(rename = "P2PK_EXPOSED")]
    P2pkExposed,
    #[serde(rename = "P2TR_KEYPATH_EXPOSED")]
    P2trKeypathExposed,
    #[serde(rename = "REUSED_HASH_EXPOSED")]
    ReusedHashExposed,
    #[serde(rename = "SCRIPT_REVEALED")]
    ScriptRevealed,
    #[serde(rename = "HASH_PROTECTED")]
    HashProtected,
    #[serde(rename = "P2MR")]
    P2mr,
    #[serde(rename = "OTHER")]
    Other,
    #[serde(rename = "EMPTY")]
    Empty,
}

impl ExposureClass {
    /// All non-empty dataset classes in deterministic schema order (`design.md` §4).
    pub const DATASET_CLASSES: [Self; 7] = [
        Self::P2pkExposed,
        Self::P2trKeypathExposed,
        Self::ReusedHashExposed,
        Self::ScriptRevealed,
        Self::HashProtected,
        Self::P2mr,
        Self::Other,
    ];

    /// Canonical uppercase string matching `design.md` §2–§4.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P2pkExposed => "P2PK_EXPOSED",
            Self::P2trKeypathExposed => "P2TR_KEYPATH_EXPOSED",
            Self::ReusedHashExposed => "REUSED_HASH_EXPOSED",
            Self::ScriptRevealed => "SCRIPT_REVEALED",
            Self::HashProtected => "HASH_PROTECTED",
            Self::P2mr => "P2MR",
            Self::Other => "OTHER",
            Self::Empty => "EMPTY",
        }
    }
}

/// Risk tier per `design.md` §2–§4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskTier {
    #[serde(rename = "T1")]
    T1,
    #[serde(rename = "T2")]
    T2,
    #[serde(rename = "T3")]
    T3,
    #[serde(rename = "none")]
    None,
}

impl RiskTier {
    /// Non-empty tiers included in dataset `by_tier` and `by_creation_year`.
    pub const DATASET_TIERS: [Self; 3] = [Self::T1, Self::T2, Self::T3];

    /// Canonical string matching `design.md` §3–§4.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::T1 => "T1",
            Self::T2 => "T2",
            Self::T3 => "T3",
            Self::None => "none",
        }
    }
}

/// Advisory or critical flags attached to a scanner report item (`design.md` §2 and §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ItemFlag {
    #[serde(rename = "XPUB_SIBLING_EXPOSED")]
    XpubSiblingExposed,
    #[serde(rename = "P2MR_PRE_ACTIVATION_UNSAFE")]
    P2mrPreActivationUnsafe,
}

/// Single unspent transaction output summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoInfo {
    /// Outpoint transaction ID (hex).
    pub txid: String,
    /// Outpoint index.
    pub vout: u32,
    /// Output value in satoshis.
    pub value_sats: u64,
    /// Confirmation height, if confirmed.
    pub height: Option<u32>,
}

/// Chain history summary for a single `scriptPubKey` (`exposure-scanner`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptHistory {
    /// Currently unspent outputs paying this scriptPubKey.
    pub utxos: Vec<UtxoInfo>,
    /// Whether any output paying this scriptPubKey has ever been spent.
    pub ever_spent: bool,
    /// First spending transaction ID, if `ever_spent` is `true`.
    pub first_spending_txid: Option<String>,
    /// Revealed redeem or witness script (hex), if P2SH/P2WSH was ever spent.
    pub revealed_script_hex: Option<String>,
}

impl ScriptHistory {
    /// Sum of unspent satoshis across all UTXOs.
    #[must_use]
    pub fn unspent_sats(&self) -> u64 {
        self.utxos.iter().map(|u| u.value_sats).sum()
    }

    /// Returns `true` if the revealed P2SH redeem script is a P2WPKH program (`0x00 0x14 <20B>`).
    #[must_use]
    pub fn revealed_script_is_p2wpkh(&self) -> bool {
        self.revealed_script_hex
            .as_deref()
            .and_then(|h| hex::decode(h).ok())
            .map(|b| ScriptBuf::from_bytes(b).is_p2wpkh())
            .unwrap_or(false)
    }
}

/// Result of classifying one scriptPubKey in `exposure-scanner`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub class: ExposureClass,
    pub tier: RiskTier,
    pub flags: Vec<ItemFlag>,
}

/// Pure, I/O-free classification function for per-address/descriptor scanning (`exposure-scanner`).
#[must_use]
pub fn classify(
    output_kind: OutputKind,
    history: &ScriptHistory,
    network: Network,
) -> Classification {
    if history.utxos.is_empty() {
        return Classification {
            class: ExposureClass::Empty,
            tier: RiskTier::None,
            flags: Vec::new(),
        };
    }

    let effective_kind = if output_kind == OutputKind::P2sh && history.revealed_script_is_p2wpkh() {
        OutputKind::P2shP2wpkh
    } else {
        output_kind
    };

    match effective_kind {
        OutputKind::P2pk => Classification {
            class: ExposureClass::P2pkExposed,
            tier: RiskTier::T1,
            flags: Vec::new(),
        },
        OutputKind::P2tr => Classification {
            class: ExposureClass::P2trKeypathExposed,
            tier: RiskTier::T1,
            flags: Vec::new(),
        },
        OutputKind::P2pkh | OutputKind::P2wpkh | OutputKind::P2shP2wpkh => {
            if history.ever_spent {
                Classification {
                    class: ExposureClass::ReusedHashExposed,
                    tier: RiskTier::T1,
                    flags: Vec::new(),
                }
            } else {
                Classification {
                    class: ExposureClass::HashProtected,
                    tier: RiskTier::T2,
                    flags: Vec::new(),
                }
            }
        }
        OutputKind::P2sh | OutputKind::P2wsh => {
            if history.ever_spent {
                Classification {
                    class: ExposureClass::ScriptRevealed,
                    tier: RiskTier::T1,
                    flags: Vec::new(),
                }
            } else {
                Classification {
                    class: ExposureClass::HashProtected,
                    tier: RiskTier::T2,
                    flags: Vec::new(),
                }
            }
        }
        OutputKind::P2mr => {
            if network == Network::Bitcoin {
                Classification {
                    class: ExposureClass::P2mr,
                    tier: RiskTier::T1,
                    flags: vec![ItemFlag::P2mrPreActivationUnsafe],
                }
            } else {
                Classification {
                    class: ExposureClass::P2mr,
                    tier: RiskTier::T3,
                    flags: Vec::new(),
                }
            }
        }
        OutputKind::Other => Classification {
            class: ExposureClass::HashProtected,
            tier: RiskTier::T2,
            flags: Vec::new(),
        },
    }
}

/// Allocation-free UTXO classification function for full-chain snapshot aggregation (`exposure-pipeline`).
///
/// Maps `(output_type, ever_spent, network)` to `(ExposureClass, RiskTier)` so every UTXO
/// reconciles cleanly across `by_class`, `by_tier`, and `by_output_type` (`design.md` §2.4 & §4).
#[must_use]
pub const fn classify_utxo(
    output_type: OutputType,
    ever_spent: bool,
    network: Network,
) -> (ExposureClass, RiskTier) {
    match output_type {
        OutputType::P2pk => (ExposureClass::P2pkExposed, RiskTier::T1),
        OutputType::P2tr => (ExposureClass::P2trKeypathExposed, RiskTier::T1),
        OutputType::P2pkh | OutputType::P2wpkh => {
            if ever_spent {
                (ExposureClass::ReusedHashExposed, RiskTier::T1)
            } else {
                (ExposureClass::HashProtected, RiskTier::T2)
            }
        }
        OutputType::P2sh | OutputType::P2wsh => {
            if ever_spent {
                (ExposureClass::ScriptRevealed, RiskTier::T1)
            } else {
                (ExposureClass::HashProtected, RiskTier::T2)
            }
        }
        OutputType::WitnessV2 => {
            if matches!(network, Network::Bitcoin) {
                (ExposureClass::P2mr, RiskTier::T1)
            } else {
                (ExposureClass::P2mr, RiskTier::T3)
            }
        }
        OutputType::Nonstandard | OutputType::OpReturn => (ExposureClass::Other, RiskTier::T2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_utxo_covers_all_output_types_and_networks() {
        assert_eq!(
            classify_utxo(OutputType::P2pk, false, Network::Bitcoin),
            (ExposureClass::P2pkExposed, RiskTier::T1)
        );
        assert_eq!(
            classify_utxo(OutputType::P2tr, false, Network::Bitcoin),
            (ExposureClass::P2trKeypathExposed, RiskTier::T1)
        );
        assert_eq!(
            classify_utxo(OutputType::P2wpkh, false, Network::Bitcoin),
            (ExposureClass::HashProtected, RiskTier::T2)
        );
        assert_eq!(
            classify_utxo(OutputType::P2wpkh, true, Network::Bitcoin),
            (ExposureClass::ReusedHashExposed, RiskTier::T1)
        );
        assert_eq!(
            classify_utxo(OutputType::P2wsh, true, Network::Bitcoin),
            (ExposureClass::ScriptRevealed, RiskTier::T1)
        );
        assert_eq!(
            classify_utxo(OutputType::WitnessV2, false, Network::Bitcoin),
            (ExposureClass::P2mr, RiskTier::T1)
        );
        assert_eq!(
            classify_utxo(OutputType::WitnessV2, false, Network::Signet),
            (ExposureClass::P2mr, RiskTier::T3)
        );
        assert_eq!(
            classify_utxo(OutputType::Nonstandard, false, Network::Bitcoin),
            (ExposureClass::Other, RiskTier::T2)
        );
    }
}
