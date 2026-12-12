use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};

use bitcoin::hashes::{sha256, Hash};
use bitcoin::Script;

use crate::error::PipelineError;

/// 128-bit truncated SHA-256 key (`first 16 bytes of SHA256(scriptPubKey)` per `design.md` §2.2).
pub type SpkKey = [u8; 16];

/// Computes `k = SHA256(scriptPubKey)[0..16]`.
#[must_use]
pub fn spk_key(script: &Script) -> SpkKey {
    let digest = sha256::Hash::hash(script.as_bytes()).to_byte_array();
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

/// Memory-compact, lock-free distinct `scriptPubKey` set (`~3.23 GiB` RAM at `2 × 10^8` keys).
///
/// Stores sorted deduplicated 16-byte keys plus a 1-bit-per-key atomic spent bitmap so
/// multi-threaded Stage 3 workers can mark `ever_spent` concurrently with zero lock contention.
#[derive(Debug)]
pub struct SpkSet {
    keys: Vec<SpkKey>,
    spent_bits: Vec<AtomicU8>,
}

impl SpkSet {
    /// Builds a sorted, deduplicated [`SpkSet`] from collected keys.
    #[must_use]
    pub fn from_keys(mut keys: Vec<SpkKey>) -> Self {
        keys.sort_unstable();
        keys.dedup();
        let bit_bytes = keys.len().div_ceil(8);
        let spent_bits = (0..bit_bytes).map(|_| AtomicU8::new(0)).collect();
        Self { keys, spent_bits }
    }

    /// Number of distinct `scriptPubKey` digests in the set.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns `true` if the set contains zero keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Returns `true` if `key` exists in the UTXO membership set.
    #[must_use]
    pub fn contains(&self, key: &SpkKey) -> bool {
        self.keys.binary_search(key).is_ok()
    }

    /// If `key` is present in the UTXO set, atomically marks it `ever_spent = true`
    /// and returns `true`.
    pub fn mark_spent(&self, key: &SpkKey) -> bool {
        if let Ok(idx) = self.keys.binary_search(key) {
            let byte_idx = idx >> 3;
            let mask = 1u8 << (idx & 7);
            self.spent_bits[byte_idx].fetch_or(mask, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Returns `true` if `key` is in the set and has been marked `ever_spent`.
    #[must_use]
    pub fn is_spent(&self, key: &SpkKey) -> bool {
        if let Ok(idx) = self.keys.binary_search(key) {
            let byte_idx = idx >> 3;
            let mask = 1u8 << (idx & 7);
            (self.spent_bits[byte_idx].load(Ordering::Relaxed) & mask) != 0
        } else {
            false
        }
    }

    /// Count of distinct keys currently marked `ever_spent`.
    #[must_use]
    pub fn spent_count(&self) -> usize {
        self.spent_bits
            .iter()
            .map(|b| b.load(Ordering::Relaxed).count_ones() as usize)
            .sum()
    }

    /// Persists the sorted key table atomically via `tmp` + `rename`.
    pub fn save_keys(&self, path: &Path) -> Result<(), PipelineError> {
        let tmp = path.with_extension("keys.tmp");
        {
            let mut w = BufWriter::with_capacity(256 * 1024, File::create(&tmp)?);
            w.write_all(&(self.keys.len() as u64).to_le_bytes())?;
            for k in &self.keys {
                w.write_all(k)?;
            }
            w.flush()?;
        }
        fs::rename(tmp, path)?;
        Ok(())
    }

    /// Loads a previously persisted sorted key table.
    pub fn load_keys(path: &Path) -> Result<Self, PipelineError> {
        let mut r = BufReader::with_capacity(256 * 1024, File::open(path)?);
        let mut len_buf = [0u8; 8];
        r.read_exact(&mut len_buf)?;
        let count = usize::try_from(u64::from_le_bytes(len_buf)).map_err(|_| {
            PipelineError::CorruptSnapshot("SpkSet key count overflows usize".to_string())
        })?;
        let mut keys = Vec::with_capacity(count);
        for _ in 0..count {
            let mut k = [0u8; 16];
            r.read_exact(&mut k)?;
            keys.push(k);
        }
        let bit_bytes = keys.len().div_ceil(8);
        let spent_bits = (0..bit_bytes).map(|_| AtomicU8::new(0)).collect();
        Ok(Self { keys, spent_bits })
    }

    /// Persists the current `spent_bits` bitmap atomically via `tmp` + `rename`.
    pub fn save_spent_bits(&self, path: &Path) -> Result<(), PipelineError> {
        let tmp = path.with_extension("bits.tmp");
        {
            let mut w = BufWriter::new(File::create(&tmp)?);
            let raw: Vec<u8> = self
                .spent_bits
                .iter()
                .map(|b| b.load(Ordering::Relaxed))
                .collect();
            w.write_all(&raw)?;
            w.flush()?;
        }
        fs::rename(tmp, path)?;
        Ok(())
    }

    /// Restores the `spent_bits` bitmap from a checkpoint file.
    pub fn load_spent_bits(&self, path: &Path) -> Result<(), PipelineError> {
        let raw = fs::read(path)?;
        if raw.len() != self.spent_bits.len() {
            return Err(PipelineError::CorruptSnapshot(format!(
                "spent_bits checkpoint size mismatch: got {}, expected {}",
                raw.len(),
                self.spent_bits.len()
            )));
        }
        for (slot, byte) in self.spent_bits.iter().zip(raw) {
            slot.store(byte, Ordering::Relaxed);
        }
        Ok(())
    }
}
