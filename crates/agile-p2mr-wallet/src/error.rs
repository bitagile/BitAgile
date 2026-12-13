use agile_primitives::PrimitiveError;
use thiserror::Error;

/// Typed error domain for `agile-p2mr-wallet`.
///
/// Covers `BIP-AgileHD` derivation, Witness v2 `P2MR` Merkle construction and
/// verification, Bech32m address encoding, stateful counter WAL anti-rollback
/// checks, and `S0/S1/S2` lifecycle circuit-breaker guards.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AgileWalletError {
    /// Non-hardened BIP-32 child index (`< 0x8000_0000`) was requested.
    #[error("unhardened BIP-32 derivation is forbidden in BIP-AgileHD")]
    UnhardenedDerivationForbidden,

    /// Logical index passed to a hardening constructor already had bit 31 set.
    #[error("unhardened logical index out of range (< 2^31 required): {0}")]
    IndexOutOfRange(u32),

    /// Invalid BIP-32 seed length or out-of-range master/child scalar.
    #[error("invalid BIP-32 master or child key: {0}")]
    InvalidKeyMaterial(&'static str),

    /// Invalid `BIP-AgileHD` purpose, coin type, suite family, or role segment.
    #[error("invalid BIP-AgileHD path segment: {0}")]
    InvalidDerivationPath(&'static str),

    /// Reserved `suite_family' = 3'` (formerly `0xc6`) is forbidden in v1 (Spec 01 §3.1).
    #[error("suite_family' {0}' is reserved and unused in BitAgile v1")]
    ReservedSuiteFamily(u32),

    /// Production `P2MR` tree has `< 2` leaves or `< 2` distinct hardness assumptions.
    #[error("orthogonality violation: P2MR tree requires >= 2 leaves across >= 2 distinct hardness assumptions")]
    InsufficientOrthogonality,

    /// Tree exceeds BIP-360 maximum Merkle depth (`m > 128`).
    #[error("P2MR Merkle depth exceeds maximum of 128")]
    MerkleDepthExceeded,

    /// Unsupported or reserved leaf version (such as `0xc6` or odd leaf version).
    #[error("unsupported or reserved P2MR leaf version: {0:#04x}")]
    UnsupportedLeafVersion(u8),

    /// Unsupported `alg_tag` for a `0xc2` or `0xc4` leaf.
    #[error("unsupported alg_tag {alg_tag:#04x} for leaf_version {leaf_version:#04x}")]
    UnsupportedAlgTag { leaf_version: u8, alg_tag: u8 },

    /// Malformed leaf script bytes.
    #[error("malformed P2MR leaf script: {0}")]
    MalformedLeafScript(&'static str),

    /// Malformed BIP-360 compact control block (`1 + 32*m` bytes, parity bit = 1, `1 <= m <= 128`).
    #[error("malformed P2MR control block: {0}")]
    MalformedControlBlock(&'static str),

    /// Malformed P2MR witness stack count or oversized witness element.
    #[error("malformed P2MR witness stack: {0}")]
    MalformedWitness(&'static str),

    /// Reconstructed Merkle root did not match the Witness v2 output root.
    #[error("P2MR Merkle root inclusion check failed")]
    MerkleRootMismatch,

    /// `TaggedHash("BitAgile/PK", alg_tag || raw_pk)` did not match leaf commitment.
    #[error("agile public-key commitment mismatch")]
    PublicKeyCommitmentMismatch,

    /// Invalid Witness v2 `ScriptPubKey` or BIP-350 `Bech32m` address.
    #[error("invalid Witness v2 P2MR address or scriptPubKey: {0}")]
    InvalidAddress(String),

    /// Attempted spend on an `S2` circuit-broken suite (Spec 02 §2.1).
    #[error("cryptographic suite {0:#04x} is disabled (S2 circuit breaker tripped)")]
    SuiteDisabled(u8),

    /// Transaction spending an `S1` isolated input pays a non-`P2MR` output.
    #[error("S1 isolated spend requires all outputs to target upgraded P2MR scripts")]
    InvalidS1DrainOutput,

    /// Transaction Verification Cost Units exceeded the per-block ceiling (`80,000 VCU`).
    #[error("transaction VCU {total_vcu} exceeds block ceiling {max_vcu}")]
    VcuBudgetExceeded { total_vcu: u32, max_vcu: u32 },

    /// Stateful hash counter rollback, corruption, or tainted key detected.
    #[error("stateful hash counter rollback or corrupted generation lock detected")]
    CounterRollbackDetected,

    /// Stateful counter persistence I/O or configuration failure.
    #[error("stateful counter persistence failure: {0}")]
    CounterPersistenceFailure(String),

    /// All leaves in the P2MR tree are disabled and no rescue path is available.
    #[error("no viable spend leaf remains in P2MR tree")]
    NoViableSpendLeaf,

    /// Underlying cryptographic suite error.
    #[error("cryptographic primitive error: {0}")]
    Primitive(#[from] PrimitiveError),
}
