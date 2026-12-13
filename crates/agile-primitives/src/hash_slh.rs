use fips205::slh_dsa_sha2_128s;
use fips205::traits::{KeyGen, SerDes, Signer, Verifier};
use zeroize::Zeroizing;

use crate::error::PrimitiveError;
use crate::suite::{
    AgileCryptoSuite, DerivedKeypair, HardnessAssumption, SecretKeyBytes, SignContext,
};
use crate::tagged_hash::{compute_pk_commitment, derive_keygen_seed, SUITE_FAMILY_ID_HASH};

/// `0xca` `SLH-DSA-SHA2-128s` (FIPS 205) stateless symmetric-hash-only signature suite (Spec 01 Draft v0.3.1 / ADR 0002).
///
/// Per Spec 01 v0.3.1 §3.2 (Sub-option K1), key generation expands `leaf_entropy_32` via
/// `SHAKE256("BitAgile-KeyGen-v1" || 0x02 || 0x12 || leaf_entropy_32)` into
/// 48 bytes split as `SK.seed = [0..16]`, `SK.prf = [16..32]`, `PK.seed = [32..48]`,
/// and invokes `slh_keygen_internal(SK.seed, SK.prf, PK.seed)`, decoupling derived keys
/// from the wire `P2MR` `leaf_version` (`0xca`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SlhDsaSha2_128sSuite;

impl SlhDsaSha2_128sSuite {
    /// Canonical `P2MR` `leaf_version` for symmetric-hash-only suites (`0xca`, ADR 0002).
    pub const SUITE_ID: u8 = 0xca;
    /// Immutable logical `suite_family_id` for `SHAKE256` keygen domain separation (`0x02`, ADR 0002 K1).
    pub const SUITE_FAMILY_ID: u8 = SUITE_FAMILY_ID_HASH;
    /// Registry algorithm tag for `SLH-DSA-SHA2-128s` (Spec 01 §2).
    pub const ALG_TAG: u8 = 0x12;
    /// Provisional verification cost in VCU (Spec 02 §4 note).
    pub const VCU_COST: u32 = 60;
    /// FIPS 205 SLH-DSA-SHA2-128s public key length in bytes.
    pub const PK_LEN: usize = slh_dsa_sha2_128s::PK_LEN;
    /// FIPS 205 SLH-DSA-SHA2-128s secret key length in bytes.
    pub const SK_LEN: usize = slh_dsa_sha2_128s::SK_LEN;
    /// FIPS 205 SLH-DSA-SHA2-128s signature length in bytes.
    pub const SIG_LEN: usize = slh_dsa_sha2_128s::SIG_LEN;

    /// Direct FIPS 205 `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` entry point
    /// for KAT verification.
    #[must_use]
    pub fn keygen_from_seeds(
        sk_seed: &[u8; 16],
        sk_prf: &[u8; 16],
        pk_seed: &[u8; 16],
    ) -> DerivedKeypair {
        let (pk, sk) = slh_dsa_sha2_128s::KG::keygen_with_seeds(sk_seed, sk_prf, pk_seed);
        let sk_bytes = Zeroizing::new(sk.into_bytes());
        DerivedKeypair {
            public_key: pk.into_bytes().to_vec(),
            secret_key: SecretKeyBytes::new(sk_bytes.to_vec()),
        }
    }
}

impl AgileCryptoSuite for SlhDsaSha2_128sSuite {
    fn suite_id(&self) -> u8 {
        Self::SUITE_ID
    }

    fn alg_tag(&self) -> u8 {
        Self::ALG_TAG
    }

    fn assumption(&self) -> HardnessAssumption {
        HardnessAssumption::SymmetricHashOnly
    }

    fn vcu_cost(&self) -> u32 {
        Self::VCU_COST
    }

    fn derive_keypair_from_entropy(
        &self,
        leaf_entropy: &[u8; 32],
    ) -> Result<DerivedKeypair, PrimitiveError> {
        let stream = derive_keygen_seed::<48>(Self::SUITE_FAMILY_ID, Self::ALG_TAG, leaf_entropy);
        let mut sk_seed = Zeroizing::new([0u8; 16]);
        let mut sk_prf = Zeroizing::new([0u8; 16]);
        let mut pk_seed = Zeroizing::new([0u8; 16]);
        sk_seed.copy_from_slice(&stream[0..16]);
        sk_prf.copy_from_slice(&stream[16..32]);
        pk_seed.copy_from_slice(&stream[32..48]);
        Ok(Self::keygen_from_seeds(&sk_seed, &sk_prf, &pk_seed))
    }

    fn pk_commitment(&self, pk: &[u8]) -> Result<[u8; 32], PrimitiveError> {
        let pk_arr: [u8; Self::PK_LEN] = pk.try_into().map_err(|_| {
            PrimitiveError::InvalidPublicKey("SLH-DSA-SHA2-128s public key must be 32 bytes")
        })?;
        slh_dsa_sha2_128s::PublicKey::try_from_bytes(&pk_arr).map_err(|_| {
            PrimitiveError::InvalidPublicKey("invalid SLH-DSA-SHA2-128s public key encoding")
        })?;
        Ok(compute_pk_commitment(Self::ALG_TAG, pk))
    }

    fn sign(&self, sk: &SecretKeyBytes, ctx: &SignContext) -> Result<Vec<u8>, PrimitiveError> {
        let sk_arr: [u8; Self::SK_LEN] = sk.as_bytes().try_into().map_err(|_| {
            PrimitiveError::InvalidSecretKey("SLH-DSA-SHA2-128s secret key must be 64 bytes")
        })?;
        let sk_arr = Zeroizing::new(sk_arr);
        let priv_key = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(&*sk_arr).map_err(|_| {
            PrimitiveError::InvalidSecretKey("invalid SLH-DSA-SHA2-128s public key encoding")
        })?;
        let sig = priv_key
            .try_sign(&ctx.sighash, &[], false)
            .map_err(|_| PrimitiveError::SigningFailed("SLH-DSA-SHA2-128s signing failed"))?;
        Ok(sig.to_vec())
    }

    fn verify(&self, pk: &[u8], sighash: &[u8; 32], sig: &[u8]) -> Result<(), PrimitiveError> {
        let pk_arr: [u8; Self::PK_LEN] = pk.try_into().map_err(|_| {
            PrimitiveError::InvalidPublicKey("SLH-DSA-SHA2-128s public key must be 32 bytes")
        })?;
        let sig_arr: [u8; Self::SIG_LEN] = sig.try_into().map_err(|_| {
            PrimitiveError::MalformedSignature(
                "SLH-DSA-SHA2-128s signature must be exactly 7,856 bytes",
            )
        })?;
        let pub_key = slh_dsa_sha2_128s::PublicKey::try_from_bytes(&pk_arr).map_err(|_| {
            PrimitiveError::InvalidPublicKey("invalid SLH-DSA-SHA2-128s public key encoding")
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
