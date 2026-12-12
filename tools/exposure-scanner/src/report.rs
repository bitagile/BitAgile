use std::collections::{BTreeMap, BTreeSet};

use bitcoin::Network;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::backend::ChainBackend;
use crate::classify::{classify, ExposureClass, ItemFlag, RiskTier};
use crate::input::ScanTarget;

/// Aggregate totals per [`RiskTier`] (`design.md` §3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierTotal {
    pub sats: u64,
    pub outputs: usize,
}

/// Aggregate totals per [`ExposureClass`] (`design.md` §3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassTotal {
    pub sats: u64,
    pub outputs: usize,
    pub addresses: usize,
}

/// Per-address/script item in `report.json` (`design.md` §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportItem {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub descriptor_ref: Option<String>,
    pub class: ExposureClass,
    pub tier: RiskTier,
    pub unspent_sats: u64,
    pub unspent_outputs: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_exposing_txid: Option<String>,
    pub flags: Vec<ItemFlag>,
}

/// Failed backend lookup recorded in `report.json` (`design.md` §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedLookup {
    pub address: String,
    pub error: String,
}

/// Version 1 exposure report schema (`design.md` §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureReport {
    pub schema_version: u32,
    pub network: String,
    pub generated_at: String,
    pub backend: String,
    pub totals: BTreeMap<String, TierTotal>,
    pub by_class: BTreeMap<String, ClassTotal>,
    pub items: Vec<ReportItem>,
    pub failed_lookups: Vec<FailedLookup>,
}

/// Maps `bitcoin::Network` to the canonical schema string (`design.md` §3).
#[must_use]
pub const fn network_name(network: Network) -> &'static str {
    match network {
        Network::Bitcoin => "mainnet",
        Network::Testnet | Network::Testnet4 => "testnet",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
    }
}

/// Executes a full scan across `targets` using `backend`, producing [`ExposureReport`].
pub fn run_scan<B: ChainBackend>(
    targets: &[ScanTarget],
    backend: &B,
    network: Network,
) -> ExposureReport {
    let mut items = Vec::with_capacity(targets.len());
    let mut failed_lookups = Vec::new();
    let mut xpub_exposed_descriptors: BTreeSet<String> = BTreeSet::new();

    for target in targets {
        match backend.lookup_script(&target.script_pubkey) {
            Ok(history) => {
                let classification = classify(target.output_kind, &history, network);
                if target.from_xpub && classification.class == ExposureClass::ReusedHashExposed {
                    if let Some(dref) = &target.descriptor_ref {
                        xpub_exposed_descriptors.insert(dref.clone());
                    }
                }
                let unspent_sats = history.unspent_sats();
                let unspent_outputs = history.utxos.len();
                items.push(ReportItem {
                    address: target.address.clone(),
                    descriptor_ref: target.descriptor_ref.clone(),
                    class: classification.class,
                    tier: classification.tier,
                    unspent_sats,
                    unspent_outputs,
                    first_exposing_txid: history.first_spending_txid,
                    flags: classification.flags,
                });
            }
            Err(err) => {
                failed_lookups.push(FailedLookup {
                    address: target.address.clone(),
                    error: err.to_string(),
                });
            }
        }
    }

    // Apply descriptor-level advisory flag when any child of an xpub descriptor is REUSED_HASH_EXPOSED.
    if !xpub_exposed_descriptors.is_empty() {
        for item in &mut items {
            if item.class != ExposureClass::Empty {
                if let Some(dref) = &item.descriptor_ref {
                    if xpub_exposed_descriptors.contains(dref)
                        && !item.flags.contains(&ItemFlag::XpubSiblingExposed)
                    {
                        item.flags.push(ItemFlag::XpubSiblingExposed);
                    }
                }
            }
        }
    }

    let mut totals: BTreeMap<String, TierTotal> = BTreeMap::new();
    let mut by_class: BTreeMap<String, ClassTotal> = BTreeMap::new();

    for item in &items {
        // EMPTY is reported for completeness in `items`, excluded from totals (design.md §2).
        if item.class == ExposureClass::Empty {
            continue;
        }
        let tier_entry = totals.entry(item.tier.as_str().to_string()).or_default();
        tier_entry.sats = tier_entry.sats.saturating_add(item.unspent_sats);
        tier_entry.outputs = tier_entry.outputs.saturating_add(item.unspent_outputs);

        let class_entry = by_class.entry(item.class.as_str().to_string()).or_default();
        class_entry.sats = class_entry.sats.saturating_add(item.unspent_sats);
        class_entry.outputs = class_entry.outputs.saturating_add(item.unspent_outputs);
        class_entry.addresses = class_entry.addresses.saturating_add(1);
    }

    ExposureReport {
        schema_version: 1,
        network: network_name(network).to_string(),
        generated_at: Utc::now().to_rfc3339(),
        backend: backend.backend_name().to_string(),
        totals,
        by_class,
        items,
        failed_lookups,
    }
}

/// Renders the human-readable Markdown report (`report.md`) per `design.md` §4 and PRD R4.
#[must_use]
pub fn render_markdown(report: &ExposureReport) -> String {
    let mut out = String::new();
    out.push_str("# Quantum Key-Exposure Report\n\n");
    out.push_str(&format!("- **Network**: `{}`\n", report.network));
    out.push_str(&format!("- **Backend**: `{}`\n", report.backend));
    out.push_str(&format!("- **Generated at**: `{}`\n", report.generated_at));
    out.push_str(&format!(
        "- **Failed lookups**: `{}`\n\n",
        report.failed_lookups.len()
    ));

    out.push_str("## Totals by Risk Tier\n\n");
    out.push_str("| Risk Tier | Unspent Sats | Unspent Outputs |\n");
    out.push_str("| :--- | ---: | ---: |\n");
    for tier in ["T1", "T2", "T3"] {
        let t = report.totals.get(tier).cloned().unwrap_or_default();
        out.push_str(&format!("| `{tier}` | {} | {} |\n", t.sats, t.outputs));
    }

    out.push_str("\n## Totals by Exposure Class\n\n");
    out.push_str("| Exposure Class | Addresses | Unspent Outputs | Unspent Sats |\n");
    out.push_str("| :--- | ---: | ---: | ---: |\n");
    for (cls, stats) in &report.by_class {
        out.push_str(&format!(
            "| `{cls}` | {} | {} | {} |\n",
            stats.addresses, stats.outputs, stats.sats
        ));
    }

    out.push_str("\n## Top 20 Holdings by Value at Risk\n\n");
    let mut ranked: Vec<&ReportItem> = report
        .items
        .iter()
        .filter(|i| i.class != ExposureClass::Empty)
        .collect();
    ranked.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then_with(|| b.unspent_sats.cmp(&a.unspent_sats))
            .then_with(|| a.address.cmp(&b.address))
    });

    out.push_str("| Rank | Tier | Class | Unspent Sats | Outputs | Address | Flags |\n");
    out.push_str("| ---: | :--- | :--- | ---: | ---: | :--- | :--- |\n");
    for (idx, item) in ranked.iter().take(20).enumerate() {
        let flags_str = if item.flags.is_empty() {
            "-".to_string()
        } else {
            item.flags
                .iter()
                .map(|f| match f {
                    ItemFlag::XpubSiblingExposed => "XPUB_SIBLING_EXPOSED",
                    ItemFlag::P2mrPreActivationUnsafe => "P2MR_PRE_ACTIVATION_UNSAFE",
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        out.push_str(&format!(
            "| {} | `{}` | `{}` | {} | {} | `{}` | {} |\n",
            idx + 1,
            item.tier.as_str(),
            item.class.as_str(),
            item.unspent_sats,
            item.unspent_outputs,
            item.address,
            flags_str
        ));
    }

    out.push_str("\n## Migration-Priority Guidance\n\n");
    out.push_str(
        "- **T1 (Critical — Long Exposure)**: Plan migration now. These outputs already expose a public key on chain (P2PK, P2TR, reused hash addresses, or revealed scripts). They will require a pre-S2 migration or a rescue path once a post-quantum output type activates on mainnet. Note that P2MR is not yet activated on mainnet; do not create mainnet P2MR outputs before consensus activation.\n",
    );
    out.push_str(
        "- **T2 (Short-Exposure Only)**: Avoid address reuse so public keys stay hidden behind hashes, and plan to migrate once P2MR activates on mainnet.\n",
    );

    if !report.failed_lookups.is_empty() {
        out.push_str("\n## Failed Lookups\n\n");
        for f in &report.failed_lookups {
            out.push_str(&format!("- `{}`: {}\n", f.address, f.error));
        }
    }

    out
}
