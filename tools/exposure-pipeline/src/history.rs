use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use bitcoin::{BlockHash, ScriptBuf};
use chrono::Datelike;
use serde::{Deserialize, Serialize};

use crate::error::PipelineError;
use crate::spkset::{spk_key, SpkSet};

/// Block-level input and timestamp data for a single height (`0..=H`).
#[derive(Debug, Clone)]
pub struct BlockSpendData {
    /// Block header timestamp (Unix seconds UTC).
    pub block_time: i64,
    /// `prevout.scriptPubKey` for every non-coinbase input spent in this block.
    pub spent_prevout_scripts: Vec<ScriptBuf>,
}

/// Abstract block source for Stage 3 (`getblock <hash> 3` on a live unpruned Core node or an in-memory test chain).
pub trait BlockHistorySource: Sync {
    fn fetch_block_spends(&self, height: u32) -> Result<BlockSpendData, PipelineError>;
}

/// Resumable checkpoint state persisted inside `workdir` during Stage 3.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryCheckpoint {
    pub target_height: u32,
    pub base_blockhash: String,
    pub chunk_size: u32,
    pub completed_chunks: BTreeSet<u32>,
}

/// Configuration for Stage 3 spend-history scanning.
#[derive(Debug, Clone, Copy)]
pub struct HistoryScanConfig {
    /// Number of worker threads fetching block ranges concurrently (default `4`).
    pub concurrency: usize,
    /// Number of blocks per checkpointable chunk (default `1,000`).
    pub chunk_size: u32,
}

impl Default for HistoryScanConfig {
    fn default() -> Self {
        Self {
            concurrency: 4,
            chunk_size: 1_000,
        }
    }
}

/// Converts a Unix timestamp (seconds) into its 4-digit UTC calendar year.
#[must_use]
pub fn utc_year_from_timestamp(ts: i64) -> u16 {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|dt| dt.year().clamp(1970, 9999) as u16)
        .unwrap_or(2009)
}

/// Runs Stage 3 across heights `0..=target_height` with bounded concurrency and atomic disk checkpoints.
///
/// Populates `spk_set` spent bits and returns `block_years` (`len == target_height + 1`),
/// mapping each creation block height to its UTC calendar year (`by_creation_year`).
pub fn scan_spend_history<S: BlockHistorySource>(
    source: &S,
    target_height: u32,
    base_blockhash: BlockHash,
    spk_set: &SpkSet,
    workdir: &Path,
    config: HistoryScanConfig,
) -> Result<Vec<u16>, PipelineError> {
    fs::create_dir_all(workdir)?;
    let concurrency = config.concurrency.max(1);
    let chunk_size = config.chunk_size.max(1);
    let total_blocks = (target_height as u64) + 1;
    let total_chunks = u32::try_from(total_blocks.div_ceil(u64::from(chunk_size)))
        .map_err(|_| PipelineError::Config("chunk count overflows u32".to_string()))?;

    let cp_path = workdir.join("history_checkpoint.json");
    let bits_path = workdir.join("spent_bits.bin");
    let years_path = workdir.join("block_years.bin");
    let base_hash_hex = base_blockhash.to_string();

    let mut block_years = vec![2009u16; total_blocks as usize];
    let mut checkpoint = if cp_path.exists() && bits_path.exists() && years_path.exists() {
        let existing: HistoryCheckpoint = serde_json::from_slice(&fs::read(&cp_path)?)?;
        if existing.target_height == target_height
            && existing.base_blockhash == base_hash_hex
            && existing.chunk_size == chunk_size
        {
            spk_set.load_spent_bits(&bits_path)?;
            load_block_years(&years_path, &mut block_years)?;
            existing
        } else {
            HistoryCheckpoint {
                target_height,
                base_blockhash: base_hash_hex,
                chunk_size,
                completed_chunks: BTreeSet::new(),
            }
        }
    } else {
        HistoryCheckpoint {
            target_height,
            base_blockhash: base_hash_hex,
            chunk_size,
            completed_chunks: BTreeSet::new(),
        }
    };

    let pending_chunks: Vec<u32> = (0..total_chunks)
        .filter(|c| !checkpoint.completed_chunks.contains(c))
        .collect();

    if pending_chunks.is_empty() {
        return Ok(block_years);
    }

    // Process pending chunks in waves of `concurrency * 4` so checkpoints flush periodically
    // while keeping `concurrency` worker threads busy inside each wave.
    let wave_size = (concurrency * 4).max(1);
    for wave in pending_chunks.chunks(wave_size) {
        let next_idx = AtomicUsize::new(0);
        type ChunkYearResults = Vec<(u32, Vec<(u32, u16)>)>;
        let results_mutex: Mutex<ChunkYearResults> = Mutex::new(Vec::new());
        let first_err: Mutex<Option<PipelineError>> = Mutex::new(None);

        std::thread::scope(|scope| {
            let workers = concurrency.min(wave.len());
            for _ in 0..workers {
                scope.spawn(|| loop {
                    if first_err.lock().expect("err mutex").is_some() {
                        break;
                    }
                    let slot = next_idx.fetch_add(1, Ordering::Relaxed);
                    if slot >= wave.len() {
                        break;
                    }
                    let chunk_id = wave[slot];
                    let start_h = chunk_id.saturating_mul(chunk_size);
                    let end_h = start_h.saturating_add(chunk_size - 1).min(target_height);

                    let mut chunk_years = Vec::with_capacity((end_h - start_h + 1) as usize);
                    for h in start_h..=end_h {
                        match source.fetch_block_spends(h) {
                            Ok(block_data) => {
                                chunk_years
                                    .push((h, utc_year_from_timestamp(block_data.block_time)));
                                for prev_spk in &block_data.spent_prevout_scripts {
                                    let key = spk_key(prev_spk);
                                    spk_set.mark_spent(&key);
                                }
                            }
                            Err(e) => {
                                let mut guard = first_err.lock().expect("err mutex");
                                if guard.is_none() {
                                    *guard = Some(e);
                                }
                                return;
                            }
                        }
                    }
                    results_mutex
                        .lock()
                        .expect("results mutex")
                        .push((chunk_id, chunk_years));
                });
            }
        });

        if let Some(err) = first_err.into_inner().expect("err mutex") {
            return Err(err);
        }

        for (chunk_id, chunk_years) in results_mutex.into_inner().expect("results mutex") {
            for (h, yr) in chunk_years {
                block_years[h as usize] = yr;
            }
            checkpoint.completed_chunks.insert(chunk_id);
        }

        // Persist atomic checkpoint (`spent_bits` -> `block_years` -> `history_checkpoint.json`).
        spk_set.save_spent_bits(&bits_path)?;
        save_block_years(&years_path, &block_years)?;
        let cp_tmp = cp_path.with_extension("json.tmp");
        fs::write(&cp_tmp, serde_json::to_vec_pretty(&checkpoint)?)?;
        fs::rename(cp_tmp, &cp_path)?;
    }

    Ok(block_years)
}

fn save_block_years(path: &Path, years: &[u16]) -> Result<(), PipelineError> {
    let tmp = path.with_extension("years.tmp");
    let mut bytes = Vec::with_capacity(years.len() * 2);
    for &y in years {
        bytes.extend_from_slice(&y.to_le_bytes());
    }
    fs::write(&tmp, bytes)?;
    fs::rename(tmp, path)?;
    Ok(())
}

fn load_block_years(path: &Path, out: &mut [u16]) -> Result<(), PipelineError> {
    let bytes = fs::read(path)?;
    if bytes.len() != out.len() * 2 {
        return Err(PipelineError::CorruptSnapshot(format!(
            "block_years checkpoint size mismatch: got {}, expected {}",
            bytes.len(),
            out.len() * 2
        )));
    }
    for (slot, chunk) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        *slot = u16::from_le_bytes([chunk[0], chunk[1]]);
    }
    Ok(())
}
