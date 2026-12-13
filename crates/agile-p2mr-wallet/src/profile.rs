#![deny(clippy::unwrap_used, clippy::expect_used, clippy::float_arithmetic)]

//! Tree construction profiles for Witness v2 `Pay-to-Merkle-Root (P2MR)` outputs.
//!
//! # Mainnet Pre-Activation Warning
//!
//! Witness v2 `P2MR` (`bc1z...`) outputs **MUST NOT** be created or funded on Bitcoin
//! mainnet before BIP-360 consensus activation (and, for [`P2mrProfile::BitAgile`] leaves
//! `0xc8`/`0xca`, before the BitAgile activation soft fork). Unupgraded nodes treat
//! Witness v2 outputs as anyone-can-spend, and BIP-360-only nodes treat unassigned leaf
//! versions (`0xc8`, `0xca`) as unconditionally succeeding (Spec 01 Draft v0.3.1 §1). Use
//! `regtest` or `signet` only until activation.

/// Policy profile governing [`crate::p2mr_tree::P2mrTreeBuilder`] validation rules.
///
/// Selecting a profile is always explicit at the Rust API level (never via Cargo feature
/// flags), defaulting to [`P2mrProfile::BitAgile`].
///
/// # Mainnet Pre-Activation Warning
///
/// Do **not** create mainnet `P2MR` (`bc1z...`) outputs under either profile before
/// BIP-360 activates on mainnet (Spec 01 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum P2mrProfile {
    /// Default BitAgile multi-assumption profile (Spec 01 Draft v0.3.1 §1–§3 / ADR 0002):
    /// - Allows `0xc0` (BIP-342 tapscript), `0xc8` (lattice), and `0xca` (hash-only) leaves
    ///   (`0xc2`/`0xc4` are left clear for upstream Bitcoin Script revisions such as BIP-441;
    ///   `0xc6` and odd leaf versions are rejected).
    /// - Requires `>= 2` leaves (`m >= 1`) spanning `>= 2` distinct cryptographic
    ///   [`agile_primitives::HardnessAssumption`] categories (Invariant I2).
    #[default]
    BitAgile,

    /// Plain BIP-360 tapscript-only profile:
    /// - Allows **only** leaf version `0xc0` (BIP-342 tapscript); any non-`0xc0` leaf is
    ///   refused with [`crate::error::AgileWalletError::UnsupportedLeafVersion`].
    /// - Skips BitAgile's multi-assumption orthogonality requirement so wallets can adopt
    ///   `agile-p2mr-wallet` for standard BIP-360 `0xc0` script trees alone.
    /// - Still enforces `m >= 1` (`>= 2` leaves): depth-0 single-leaf trees remain refused
    ///   by wallet policy (Spec 01 §1.2).
    Bip360Plain,
}
