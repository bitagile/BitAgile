use thiserror::Error;

/// Typed error domain for `exposure-scanner`.
#[derive(Debug, Error)]
pub enum ScannerError {
    /// Private key material (WIF / xprv / tprv) was supplied; strictly forbidden.
    #[error("private key material is not accepted (line {line}): remove all xprv/tprv/WIF secrets before scanning")]
    PrivateKeyRejected { line: usize },

    /// Invalid Bitcoin address or scriptPubKey on the given input line.
    #[error("invalid address or script on line {line}: {detail}")]
    InvalidAddress { line: usize, detail: String },

    /// Invalid output descriptor (error message never echoes raw xpub bytes).
    #[error("invalid descriptor at index {index}: {detail}")]
    InvalidDescriptor { index: usize, detail: String },

    /// Neither addresses nor descriptors were supplied.
    #[error("no inputs provided: pass --addresses and/or --descriptors")]
    NoInputs,

    /// Backend RPC / HTTP / fixture failure.
    #[error("backend error: {0}")]
    Backend(String),

    /// Filesystem or JSON I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
