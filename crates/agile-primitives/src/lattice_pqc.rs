use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use zeroize::Zeroizing;

use crate::error::PrimitiveError;
use crate::suite::{
    AgileCryptoSuite, DerivedKeypair, HardnessAssumption, SecretKeyBytes, SignContext,
};
use crate::tagged_hash::{compute_pk_commitment, derive_keygen_seed, SUITE_FAMILY_ID_LATTICE};

/// `0xc8` `ML-DSA-44` (FIPS 204) structured-lattice signature suite (Spec 01 Draft v0.3.1 / ADR 0002).
///
/// Per Spec 01 v0.3.1 §3.2 (Sub-option K1), key generation expands `leaf_entropy_32` via
/// `SHAKE256("BitAgile-KeyGen-v1" || 0x01 || 0x03 || leaf_entropy_32)` into a
/// 32-byte seed `ξ` and invokes `ML-DSA.KeyGen_internal(ξ)`, decoupling derived keys
/// from the wire `P2MR` `leaf_version` (`0xc8`).
#[derive(Debug, Default, Clone, Copy)]
pub struct MlDsa44Suite;

impl MlDsa44Suite {
    /// Canonical `P2MR` `leaf_version` for structured-lattice suites (`0xc8`, ADR 0002).
    pub const SUITE_ID: u8 = 0xc8;
    /// Immutable logical `suite_family_id` for `SHAKE256` keygen domain separation (`0x01`, ADR 0002 K1).
    pub const SUITE_FAMILY_ID: u8 = SUITE_FAMILY_ID_LATTICE;
    /// Registry algorithm tag for `ML-DSA-44` (Spec 01 §2).
    pub const ALG_TAG: u8 = 0x03;
    /// Verification cost in VCU (Spec 02 §4).
    pub const VCU_COST: u32 = 15;
    /// FIPS 204 ML-DSA-44 public key length in bytes.
    pub const PK_LEN: usize = ml_dsa_44::PK_LEN;
    /// FIPS 204 ML-DSA-44 secret key length in bytes.
    pub const SK_LEN: usize = ml_dsa_44::SK_LEN;
    /// FIPS 204 ML-DSA-44 signature length in bytes.
    pub const SIG_LEN: usize = ml_dsa_44::SIG_LEN;

    /// Direct FIPS 204 `ML-DSA.KeyGen_internal(ξ)` entry point for KAT verification.
    #[must_use]
    pub fn keygen_from_xi(xi: &[u8; 32]) -> DerivedKeypair {
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(xi);
        let sk_bytes = Zeroizing::new(sk.into_bytes());
        DerivedKeypair {
            public_key: pk.into_bytes().to_vec(),
            secret_key: SecretKeyBytes::new(sk_bytes.to_vec()),
        }
    }
}

impl AgileCryptoSuite for MlDsa44Suite {
    fn suite_id(&self) -> u8 {
        Self::SUITE_ID
    }

    fn alg_tag(&self) -> u8 {
        Self::ALG_TAG
    }

    fn assumption(&self) -> HardnessAssumption {
        HardnessAssumption::StructuredLattice
    }

    fn vcu_cost(&self) -> u32 {
        Self::VCU_COST
    }

    fn derive_keypair_from_entropy(
        &self,
        leaf_entropy: &[u8; 32],
    ) -> Result<DerivedKeypair, PrimitiveError> {
        let xi = derive_keygen_seed::<32>(Self::SUITE_FAMILY_ID, Self::ALG_TAG, leaf_entropy);
        Ok(Self::keygen_from_xi(&xi))
    }

    fn pk_commitment(&self, pk: &[u8]) -> Result<[u8; 32], PrimitiveError> {
        let pk_arr: [u8; Self::PK_LEN] = pk.try_into().map_err(|_| {
            PrimitiveError::InvalidPublicKey("ML-DSA-44 public key must be 1,312 bytes")
        })?;
        ml_dsa_44::PublicKey::try_from_bytes(pk_arr).map_err(|_| {
            PrimitiveError::InvalidPublicKey("invalid ML-DSA-44 public key encoding")
        })?;
        Ok(compute_pk_commitment(Self::ALG_TAG, pk))
    }

    fn sign(&self, sk: &SecretKeyBytes, ctx: &SignContext) -> Result<Vec<u8>, PrimitiveError> {
        let sk_arr: [u8; Self::SK_LEN] = sk.as_bytes().try_into().map_err(|_| {
            PrimitiveError::InvalidSecretKey("ML-DSA-44 secret key must be 2,560 bytes")
        })?;
        let sk_arr = Zeroizing::new(sk_arr);
        let priv_key = ml_dsa_44::PrivateKey::try_from_bytes(*sk_arr).map_err(|_| {
            PrimitiveError::InvalidSecretKey("invalid ML-DSA-44 secret key encoding")
        })?;
        let sig = priv_key
            .try_sign_with_seed(&[0u8; 32], &ctx.sighash, &[])
            .map_err(|_| PrimitiveError::SigningFailed("ML-DSA-44 signing failed"))?;
        Ok(sig.to_vec())
    }

    fn verify(&self, pk: &[u8], sighash: &[u8; 32], sig: &[u8]) -> Result<(), PrimitiveError> {
        let pk_arr: [u8; Self::PK_LEN] = pk.try_into().map_err(|_| {
            PrimitiveError::InvalidPublicKey("ML-DSA-44 public key must be 1,312 bytes")
        })?;
        let sig_arr: [u8; Self::SIG_LEN] = sig.try_into().map_err(|_| {
            PrimitiveError::MalformedSignature("ML-DSA-44 signature must be exactly 2,420 bytes")
        })?;
        let pub_key = ml_dsa_44::PublicKey::try_from_bytes(pk_arr).map_err(|_| {
            PrimitiveError::InvalidPublicKey("invalid ML-DSA-44 public key encoding")
        })?;
        if pub_key.verify(sighash, &sig_arr, &[]) {
            Ok(())
        } else {
            Err(PrimitiveError::VerificationFailed)
        }
    }

    fn estimated_witness_bytes(&self) -> usize {
        Self::PK_LEN + Self::SIG_LEN
    }
}
