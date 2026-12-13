use thiserror::Error;

/// Errors produced across the 6 stages of `exposure-pipeline`.
#[derive(Debug, Error)]
pub enum PipelineError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("hex decoding error: {0}")]
    Hex(#[from] hex::FromHexError),

    #[error("Bitcoin Core RPC error: {0}")]
    Rpc(String),

    #[error("invalid UTXO snapshot magic bytes (expected 'utxo\\xff')")]
    InvalidSnapshotMagic,

    #[error("unsupported UTXO snapshot version {0} (only Bitcoin Core v2 snapshots from 26.0-29.x are supported)")]
    UnsupportedSnapshotVersion(u16),

    #[error("corrupt UTXO snapshot: {0}")]
    CorruptSnapshot(String),

    #[error("R4 UTXO reconciliation failed: {0}")]
    ValidationMismatch(String),

    #[error("invalid CLI or configuration parameter: {0}")]
    Config(String),
}
