use std::fmt;

use zeroize::Zeroizing;

use crate::error::PrimitiveError;

/// Orthogonal cryptographic hardness families supported in BitAgile v1.
///
/// `0xc6` (STARK-virtualized) is intentionally excluded from v1 per ADR 0001.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HardnessAssumption {
    /// Classical elliptic-curve discrete logarithm (`secp256k1`).
    EllipticCurveDlp,
    /// Structured lattice hardness (Module-LWE / Module-SIS, e.g. ML-DSA).
    StructuredLattice,
    /// Symmetric hash-only security (SHA-256, e.g. SLH-DSA).
    SymmetricHashOnly,
}

/// Three-state cryptographic lifecycle circuit-breaker state (Spec 02 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuiteLifecycleState {
    /// Active, unrestricted signing and verification.
    ActiveS0,
    /// Isolated, drain-only to upgraded P2MR outputs with VCU surcharge.
    IsolatedS1,
    /// Disabled, bare-signature spends rejected by consensus.
    DisabledS2,
}

/// Reserved slot for future stateful hash-based signature suites (`SHRINCS` / `SHRIMPS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatefulParams {
    /// Isolated device slot identifier in `[0, 1023]`.
    pub device_slot_id: u16,
    /// Monotonically increasing one-time-signature leaf counter.
    pub monotonic_counter: u32,
}

/// Signing context passed to [`AgileCryptoSuite::sign`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignContext {
    /// 32-byte transaction signature digest (BIP-341 compatible `sighash`).
    pub sighash: [u8; 32],
    /// Optional stateful signing parameters (`None` for all Sprint 1 stateless suites).
    pub stateful: Option<StatefulParams>,
}

impl SignContext {
    /// Creates a stateless signing context for the given 32-byte `sighash`.
    #[must_use]
    pub const fn stateless(sighash: [u8; 32]) -> Self {
        Self {
            sighash,
            stateful: None,
        }
    }
}

/// Zeroized secret-key byte container with redacted `Debug` output.
#[derive(Clone)]
pub struct SecretKeyBytes(Zeroizing<Vec<u8>>);

impl SecretKeyBytes {
    /// Wraps raw secret key bytes in a zeroizing container.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Returns a read-only view of the underlying secret key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Returns the length of the secret key in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the secret key buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretKeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<REDACTED>")
    }
}

/// Deterministically derived public/secret keypair with redacted `Debug` output.
#[derive(Clone)]
pub struct DerivedKeypair {
    /// Canonical public key bytes.
    pub public_key: Vec<u8>,
    /// Zeroized secret key bytes.
    pub secret_key: SecretKeyBytes,
}

impl fmt::Debug for DerivedKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<REDACTED>")
    }
}

/// Unified, deterministic interface for BitAgile v1 signature suites.
pub trait AgileCryptoSuite {
    /// Canonical `P2MR` `leaf_version` (`0xc0`, `0xc8`, `0xca` per Spec 01 v0.3.1 / ADR 0002).
    fn suite_id(&self) -> u8;

    /// Stack algorithm tag (`alg_tag`, Spec 01 §2).
    fn alg_tag(&self) -> u8;

    /// Underlying cryptographic hardness assumption.
    fn assumption(&self) -> HardnessAssumption;

    /// Per-verification Verification Cost Units (1 VCU = 5 µs, Spec 02 §4).
    fn vcu_cost(&self) -> u32;

    /// Deterministically derives a keypair from 32-byte hardened HD leaf entropy.
    fn derive_keypair_from_entropy(
        &self,
        leaf_entropy: &[u8; 32],
    ) -> Result<DerivedKeypair, PrimitiveError>;

    /// Computes `TaggedHash("BitAgile/PK", alg_tag || pk)` after validating `pk` length.
    fn pk_commitment(&self, pk: &[u8]) -> Result<[u8; 32], PrimitiveError>;

    /// Deterministically signs `ctx.sighash` with `sk`.
    fn sign(&self, sk: &SecretKeyBytes, ctx: &SignContext) -> Result<Vec<u8>, PrimitiveError>;

    /// Deterministically verifies `sig` over `sighash` under `pk` using integer-only math.
    fn verify(&self, pk: &[u8], sighash: &[u8; 32], sig: &[u8]) -> Result<(), PrimitiveError>;

    /// Estimated witness bytes (`pk_len + sig_len`) for fee/failover routing.
    fn estimated_witness_bytes(&self) -> usize;
}
