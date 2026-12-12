use std::cmp::Ordering;
use std::collections::BTreeMap;

use bitcoin::Network;
use exposure_core::{classify_utxo, ExposureClass, OutputType, RiskTier};
use serde::{Deserialize, Serialize};

use crate::snapshot::SnapshotCoin;
use crate::spkset::{spk_key, SpkSet};

/// Default early-era ("Patoshi" pattern end) block height convention (`design.md` §2.5).
pub const DEFAULT_SATOSHI_ERA_HEIGHT_THRESHOLD: u32 = 54_316;

/// Satoshi and output count pair (`design.md` §4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketTotals {
    pub sats: u64,
    pub outputs: u64,
}

impl BucketTotals {
    pub fn record(&mut self, sats: u64) {
        self.sats = self.sats.saturating_add(sats);
        self.outputs = self.outputs.saturating_add(1);
    }
}

/// Early-era `P2PK` summary (`design.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SatoshiEraP2pk {
    pub sats: u64,
    pub outputs: u64,
    pub height_threshold: u32,
}

/// Integer basis-point share (`T1.sats / totals.sats`) rounded half-to-even (`design.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposedShareBp {
    pub numerator_sats: u64,
    pub denominator_sats: u64,
    pub basis_points: u64,
}

/// Computes `round_half_to_even(numerator * 10_000 / denominator)` using pure 128-bit integer math.
#[must_use]
pub fn compute_basis_points_half_to_even(
    numerator_sats: u64,
    denominator_sats: u64,
) -> ExposedShareBp {
    if denominator_sats == 0 {
        return ExposedShareBp {
            numerator_sats,
            denominator_sats: 0,
            basis_points: 0,
        };
    }

    let scaled = u128::from(numerator_sats) * 10_000u128;
    let denom = u128::from(denominator_sats);
    let quot = scaled / denom;
    let rem = scaled % denom;

    let rounded = match (rem * 2).cmp(&denom) {
        Ordering::Greater => quot + 1,
        Ordering::Less => quot,
        Ordering::Equal => {
            if quot % 2 == 1 {
                quot + 1
            } else {
                quot
            }
        }
    };

    ExposedShareBp {
        numerator_sats,
        denominator_sats,
        basis_points: (rounded as u64).min(10_000),
    }
}

/// Streaming Stage 4 & 5 aggregator over classified UTXOs.
#[derive(Debug, Clone)]
pub struct ExposureAggregator {
    network: Network,
    satoshi_height_threshold: u32,
    pub totals: BucketTotals,
    pub by_tier: BTreeMap<String, BucketTotals>,
    pub by_class: BTreeMap<String, BucketTotals>,
    pub by_output_type: BTreeMap<String, BucketTotals>,
    pub by_creation_year: BTreeMap<String, BTreeMap<String, BucketTotals>>,
    pub satoshi_era_p2pk: SatoshiEraP2pk,
}

impl ExposureAggregator {
    /// Creates a pre-initialized aggregator containing all required schema keys (`T1..T3`,
    /// all 7 classes, and all 9 output types initialized to `{sats: 0, outputs: 0}`).
    #[must_use]
    pub fn new(network: Network, satoshi_height_threshold: u32) -> Self {
        let mut by_tier = BTreeMap::new();
        for tier in RiskTier::DATASET_TIERS {
            by_tier.insert(tier.as_str().to_string(), BucketTotals::default());
        }

        let mut by_class = BTreeMap::new();
        for class in ExposureClass::DATASET_CLASSES {
            by_class.insert(class.as_str().to_string(), BucketTotals::default());
        }

        let mut by_output_type = BTreeMap::new();
        for otype in OutputType::ALL {
            by_output_type.insert(otype.as_str().to_string(), BucketTotals::default());
        }

        Self {
            network,
            satoshi_height_threshold,
            totals: BucketTotals::default(),
            by_tier,
            by_class,
            by_output_type,
            by_creation_year: BTreeMap::new(),
            satoshi_era_p2pk: SatoshiEraP2pk {
                sats: 0,
                outputs: 0,
                height_threshold: satoshi_height_threshold,
            },
        }
    }

    /// Classifies and folds a single [`SnapshotCoin`] into all aggregate buckets.
    pub fn observe_coin(&mut self, coin: &SnapshotCoin, spk_set: &SpkSet, block_years: &[u16]) {
        let output_type = OutputType::from_script(&coin.script_pubkey);
        let key = spk_key(&coin.script_pubkey);
        let ever_spent = spk_set.is_spent(&key);
        let (class, tier) = classify_utxo(output_type, ever_spent, self.network);

        self.totals.record(coin.value_sats);
        self.by_tier
            .entry(tier.as_str().to_string())
            .or_default()
            .record(coin.value_sats);
        self.by_class
            .entry(class.as_str().to_string())
            .or_default()
            .record(coin.value_sats);
        self.by_output_type
            .entry(output_type.as_str().to_string())
            .or_default()
            .record(coin.value_sats);

        let year = block_years
            .get(coin.height as usize)
            .copied()
            .unwrap_or(2009);
        let year_entry = self
            .by_creation_year
            .entry(format!("{year:04}"))
            .or_insert_with(|| {
                let mut m = BTreeMap::new();
                for t in RiskTier::DATASET_TIERS {
                    m.insert(t.as_str().to_string(), BucketTotals::default());
                }
                m
            });
        year_entry
            .entry(tier.as_str().to_string())
            .or_default()
            .record(coin.value_sats);

        if output_type == OutputType::P2pk && coin.height <= self.satoshi_height_threshold {
            self.satoshi_era_p2pk.sats = self.satoshi_era_p2pk.sats.saturating_add(coin.value_sats);
            self.satoshi_era_p2pk.outputs = self.satoshi_era_p2pk.outputs.saturating_add(1);
        }
    }

    /// Computes `exposed_share_bp` (`T1.sats / totals.sats`).
    #[must_use]
    pub fn exposed_share_bp(&self) -> ExposedShareBp {
        let t1_sats = self.by_tier.get("T1").map_or(0, |b| b.sats);
        compute_basis_points_half_to_even(t1_sats, self.totals.sats)
    }
}
