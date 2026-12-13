use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use bitcoin::hashes::{sha256, Hash};
use bitcoin::BlockHash;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::aggregate::{BucketTotals, ExposedShareBp, ExposureAggregator, SatoshiEraP2pk};
use crate::error::PipelineError;
use crate::snapshot::SnapshotHeader;

/// Current dataset JSON schema version (`design.md` §4).
pub const DATASET_SCHEMA_VERSION: u32 = 1;

/// Current methodology version (`data/exposure/METHODOLOGY.md`).
pub const METHODOLOGY_VERSION: u32 = 1;

/// Block identifier inside [`ExposureDataset`] (`design.md` §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetBlock {
    pub height: u32,
    pub hash: String,
    pub time: u64,
}

/// Provenance metadata inside [`ExposureDataset`] (`design.md` §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetSource {
    pub bitcoin_core_version: String,
    pub pipeline_commit: String,
}

/// Top-level aggregate-only exposure dataset matching `dataset.v1.schema.json` (`design.md` §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureDataset {
    pub schema_version: u32,
    pub methodology_version: u32,
    pub chain: String,
    pub block: DatasetBlock,
    pub source: DatasetSource,
    pub totals: BucketTotals,
    pub by_tier: BTreeMap<String, BucketTotals>,
    pub by_class: BTreeMap<String, BucketTotals>,
    pub by_output_type: BTreeMap<String, BucketTotals>,
    pub by_creation_year: BTreeMap<String, BTreeMap<String, BucketTotals>>,
    pub satoshi_era_p2pk: SatoshiEraP2pk,
    pub exposed_share_bp: ExposedShareBp,
}

/// Expected chain UTXO totals from `gettxoutsetinfo("none")` + `getblockhash(H)` for R4 reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedTxOutSetInfo {
    pub height: u32,
    pub block_hash: BlockHash,
    pub txouts: u64,
    pub total_amount_sats: u64,
}

/// Separate `.meta.json` sidecar carrying wall-clock and resource diagnostics (`R5` / `design.md` §2.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetSidecarMeta {
    pub dataset_file: String,
    pub sha256: String,
    pub generated_at: String,
    pub runtime_ms: u64,
    pub peak_rss_bytes: Option<u64>,
}

/// Entry inside `data/exposure/index.json` (`design.md` §2.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetIndexEntry {
    pub height: u32,
    pub hash: String,
    pub time: u64,
    pub chain: String,
    pub file: String,
    pub sha256: String,
}

/// Ordered dataset manifest at `data/exposure/index.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetIndex {
    pub schema_version: u32,
    pub datasets: Vec<DatasetIndexEntry>,
}

/// Output paths written by [`emit_dataset_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedBundle {
    pub dataset_path: PathBuf,
    pub sha256_path: PathBuf,
    pub meta_path: PathBuf,
    pub index_path: PathBuf,
    pub sha256_hex: String,
}

impl ExposureDataset {
    /// Builds an [`ExposureDataset`] from a completed [`ExposureAggregator`].
    #[must_use]
    pub fn from_aggregator(
        chain: String,
        block: DatasetBlock,
        source: DatasetSource,
        agg: &ExposureAggregator,
    ) -> Self {
        let exposed_share_bp = agg.exposed_share_bp();
        Self {
            schema_version: DATASET_SCHEMA_VERSION,
            methodology_version: METHODOLOGY_VERSION,
            chain,
            block,
            source,
            totals: agg.totals,
            by_tier: agg.by_tier.clone(),
            by_class: agg.by_class.clone(),
            by_output_type: agg.by_output_type.clone(),
            by_creation_year: agg.by_creation_year.clone(),
            satoshi_era_p2pk: agg.satoshi_era_p2pk,
            exposed_share_bp,
        }
    }
}

/// Enforces PRD R4 / `design.md` §3 reconciliation rules.
///
/// Aborts before any dataset file is written if satoshi totals, UTXO counts, or the snapshot's
/// base block hash disagree with `gettxoutsetinfo` / `getblockhash(H)`.
pub fn validate_r4(
    agg: &ExposureAggregator,
    snapshot_header: &SnapshotHeader,
    expected: &ExpectedTxOutSetInfo,
) -> Result<(), PipelineError> {
    if snapshot_header.base_blockhash != expected.block_hash {
        return Err(PipelineError::ValidationMismatch(format!(
            "snapshot base_blockhash {} != getblockhash({}) {}",
            snapshot_header.base_blockhash, expected.height, expected.block_hash
        )));
    }
    if agg.totals.outputs != expected.txouts {
        return Err(PipelineError::ValidationMismatch(format!(
            "classified outputs {} != gettxoutsetinfo.txouts {}",
            agg.totals.outputs, expected.txouts
        )));
    }
    if agg.totals.sats != expected.total_amount_sats {
        return Err(PipelineError::ValidationMismatch(format!(
            "classified sats {} != gettxoutsetinfo.total_amount_sats {}",
            agg.totals.sats, expected.total_amount_sats
        )));
    }
    Ok(())
}

/// Canonicalizes a JSON [`Value`] by recursively sorting all object keys lexicographically.
#[must_use]
pub fn canonicalize_json_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted_entries: Vec<(String, Value)> = map.into_iter().collect();
            sorted_entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut out = Map::new();
            for (k, v) in sorted_entries {
                out.insert(k, canonicalize_json_value(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => {
            Value::Array(items.into_iter().map(canonicalize_json_value).collect())
        }
        other => other,
    }
}

/// Serializes any `Serialize` value deterministically with recursively sorted JSON keys and a trailing newline.
pub fn serialize_deterministic_json<T: Serialize>(value: &T) -> Result<Vec<u8>, PipelineError> {
    let raw_val = serde_json::to_value(value)?;
    let canonical = canonicalize_json_value(raw_val);
    let mut bytes = serde_json::to_vec_pretty(&canonical)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Validates R4 reconciliation and atomically writes `<height>-<blockhash12>.json`,
/// `.json.sha256`, `.meta.json`, and updates `index.json` ordered by height (`design.md` §2.6).
pub fn validate_and_emit_dataset(
    agg: &ExposureAggregator,
    snapshot_header: &SnapshotHeader,
    expected: &ExpectedTxOutSetInfo,
    dataset: &ExposureDataset,
    out_dir: &Path,
    runtime_ms: u64,
    peak_rss_bytes: Option<u64>,
) -> Result<EmittedBundle, PipelineError> {
    // R4 gate: any mismatch returns Err immediately before touching `out_dir`.
    validate_r4(agg, snapshot_header, expected)?;
    emit_dataset_bundle(dataset, out_dir, runtime_ms, peak_rss_bytes)
}

/// Emits `<height>-<blockhash12>.json`, `.json.sha256`, `.meta.json`, and updates `index.json`.
pub fn emit_dataset_bundle(
    dataset: &ExposureDataset,
    out_dir: &Path,
    runtime_ms: u64,
    peak_rss_bytes: Option<u64>,
) -> Result<EmittedBundle, PipelineError> {
    fs::create_dir_all(out_dir)?;

    let hash_prefix: String = dataset.block.hash.chars().take(12).collect();
    let base_stem = format!("{}-{}", dataset.block.height, hash_prefix);
    let json_filename = format!("{base_stem}.json");
    let sha_filename = format!("{base_stem}.json.sha256");
    let meta_filename = format!("{base_stem}.meta.json");

    let dataset_bytes = serialize_deterministic_json(dataset)?;
    let sha256_hex = sha256::Hash::hash(&dataset_bytes).to_string();

    let dataset_path = out_dir.join(&json_filename);
    let sha256_path = out_dir.join(&sha_filename);
    let meta_path = out_dir.join(&meta_filename);
    let index_path = out_dir.join("index.json");

    atomic_write(&dataset_path, &dataset_bytes)?;
    let sha_line = format!("{sha256_hex}  {json_filename}\n");
    atomic_write(&sha256_path, sha_line.as_bytes())?;

    let meta = DatasetSidecarMeta {
        dataset_file: json_filename.clone(),
        sha256: sha256_hex.clone(),
        generated_at: Utc::now().to_rfc3339(),
        runtime_ms,
        peak_rss_bytes,
    };
    let meta_bytes = serialize_deterministic_json(&meta)?;
    atomic_write(&meta_path, &meta_bytes)?;

    let mut index = if index_path.exists() {
        serde_json::from_slice::<DatasetIndex>(&fs::read(&index_path)?)?
    } else {
        DatasetIndex {
            schema_version: DATASET_SCHEMA_VERSION,
            datasets: Vec::new(),
        }
    };

    index.datasets.retain(|e| {
        !(e.height == dataset.block.height
            && e.hash == dataset.block.hash
            && e.chain == dataset.chain)
    });
    index.datasets.push(DatasetIndexEntry {
        height: dataset.block.height,
        hash: dataset.block.hash.clone(),
        time: dataset.block.time,
        chain: dataset.chain.clone(),
        file: json_filename,
        sha256: sha256_hex.clone(),
    });
    index
        .datasets
        .sort_by(|a, b| (a.height, &a.chain, &a.hash).cmp(&(b.height, &b.chain, &b.hash)));

    let index_bytes = serialize_deterministic_json(&index)?;
    atomic_write(&index_path, &index_bytes)?;

    Ok(EmittedBundle {
        dataset_path,
        sha256_path,
        meta_path,
        index_path,
        sha256_hex,
    })
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), PipelineError> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(tmp, path)?;
    Ok(())
}
