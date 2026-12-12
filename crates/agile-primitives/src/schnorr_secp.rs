use secp256k1::{schnorr, Keypair, Message, Secp256k1, XOnlyPublicKey};
use zeroize::Zeroizing;

use crate::error::PrimitiveError;
use crate::suite::{
    AgileCryptoSuite, DerivedKeypair, HardnessAssumption, SecretKeyBytes, SignContext,
};
use crate::tagged_hash::compute_pk_commitment;

/// `0xc0` BIP-340 `secp256k1` Schnorr signature suite.
///
/// Per Spec 01 §3.2, `0xc0` does **not** expand `leaf_entropy_32` through
/// `SHAKE256`; the 32-byte hardened BIP-32 leaf entropy is used directly as
/// the `secp256k1` secret scalar.
#[derive(Debug, Default, Clone, Copy)]
pub struct SchnorrSecp256k1Suite;

impl SchnorrSecp256k1Suite {
    /// P2MR `leaf_version` for classical BIP-340 Schnorr.
    pub const SUITE_ID: u8 = 0xc0;
    /// Registry algorithm tag (BIP-342 `OP_CHECKSIG`).
    pub const ALG_TAG: u8 = 0x00;
    /// Verification cost in VCU (Spec 02 §4).
    pub const VCU_COST: u32 = 10;
    /// X-only public key length in bytes.
    pub const PK_LEN: usize = 32;
    /// Secret scalar length in bytes.
    pub const SK_LEN: usize = 32;
    /// BIP-340 Schnorr signature length in bytes.
    pub const SIG_LEN: usize = 64;
}

impl AgileCryptoSuite for SchnorrSecp256k1Suite {
    fn suite_id(&self) -> u8 {
        Self::SUITE_ID
    }

    fn alg_tag(&self) -> u8 {
        Self::ALG_TAG
    }

    fn assumption(&self) -> HardnessAssumption {
        HardnessAssumption::EllipticCurveDlp
    }

    fn vcu_cost(&self) -> u32 {
        Self::VCU_COST
    }

    fn derive_keypair_from_entropy(
        &self,
        leaf_entropy: &[u8; 32],
    ) -> Result<DerivedKeypair, PrimitiveError> {
        let secp = Secp256k1::signing_only();
        let keypair = Keypair::from_seckey_slice(&secp, leaf_entropy).map_err(|_| {
            PrimitiveError::InvalidEntropy("leaf_entropy is not a valid secp256k1 scalar")
        })?;
        let (xonly_pk, _parity) = XOnlyPublicKey::from_keypair(&keypair);
        let secret_bytes = Zeroizing::new(keypair.secret_bytes());
        Ok(DerivedKeypair {
            public_key: xonly_pk.serialize().to_vec(),
            secret_key: SecretKeyBytes::new(secret_bytes.to_vec()),
        })
    }

    fn pk_commitment(&self, pk: &[u8]) -> Result<[u8; 32], PrimitiveError> {
        if pk.len() != Self::PK_LEN {
            return Err(PrimitiveError::InvalidPublicKey(
                "secp256k1 x-only public key must be 32 bytes",
            ));
        }
        XOnlyPublicKey::from_slice(pk).map_err(|_| {
            PrimitiveError::InvalidPublicKey("invalid secp256k1 x-only public key encoding")
        })?;
        Ok(compute_pk_commitment(Self::ALG_TAG, pk))
    }

    fn sign(&self, sk: &SecretKeyBytes, ctx: &SignContext) -> Result<Vec<u8>, PrimitiveError> {
        if sk.len() != Self::SK_LEN {
            return Err(PrimitiveError::InvalidSecretKey(
                "secp256k1 secret key must be 32 bytes",
            ));
        }
        let secp = Secp256k1::signing_only();
        let keypair = Keypair::from_seckey_slice(&secp, sk.as_bytes())
            .map_err(|_| PrimitiveError::InvalidSecretKey("invalid secp256k1 secret scalar"))?;
        let msg = Message::from_digest(ctx.sighash);
        let sig = secp.sign_schnorr_no_aux_rand(&msg, &keypair);
        Ok(sig.serialize().to_vec())
    }

    fn verify(&self, pk: &[u8], sighash: &[u8; 32], sig: &[u8]) -> Result<(), PrimitiveError> {
        if pk.len() != Self::PK_LEN {
            return Err(PrimitiveError::InvalidPublicKey(
                "secp256k1 x-only public key must be 32 bytes",
            ));
        }
        if sig.len() != Self::SIG_LEN {
            return Err(PrimitiveError::MalformedSignature(
                "BIP-340 Schnorr signature must be exactly 64 bytes",
            ));
        }
        let xonly_pk = XOnlyPublicKey::from_slice(pk).map_err(|_| {
            PrimitiveError::InvalidPublicKey("invalid secp256k1 x-only public key encoding")
        })?;
        let schnorr_sig = schnorr::Signature::from_slice(sig).map_err(|_| {
            PrimitiveError::MalformedSignature("invalid BIP-340 Schnorr signature encoding")
        })?;
        let msg = Message::from_digest(*sighash);
        let secp = Secp256k1::verification_only();
        secp.verify_schnorr(&schnorr_sig, &msg, &xonly_pk)
            .map_err(|_| PrimitiveError::VerificationFailed)
    }

    fn estimated_witness_bytes(&self) -> usize {
        Self::PK_LEN + Self::SIG_LEN
    }
}
