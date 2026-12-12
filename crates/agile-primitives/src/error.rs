use thiserror::Error;

/// Typed error domain for `agile-primitives`.
///
/// Every verification and deserialization path returns explicit errors rather
/// than panicking.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PrimitiveError {
    /// Secret key length or encoding is invalid for the selected suite.
    #[error("invalid secret key: {0}")]
    InvalidSecretKey(&'static str),

    /// Public key length or canonical encoding is invalid for the selected suite.
    #[error("invalid public key: {0}")]
    InvalidPublicKey(&'static str),

    /// Entropy seed is invalid for the selected suite (e.g., out-of-range secp256k1 scalar).
    #[error("invalid keygen entropy: {0}")]
    InvalidEntropy(&'static str),

    /// Signature byte length or canonical encoding is invalid (including trailing bytes).
    #[error("malformed signature: {0}")]
    MalformedSignature(&'static str),

    /// Signing failed inside the underlying cryptographic backend.
    #[error("signing failed: {0}")]
    SigningFailed(&'static str),

    /// Signature verification failed cryptographically.
    #[error("signature verification failed")]
    VerificationFailed,
}
