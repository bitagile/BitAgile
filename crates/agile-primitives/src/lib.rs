#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

//! `agile-primitives`: deterministic, integer-only cryptographic signature
//! suites for BitAgile v1.
//!
//! Exposes three orthogonal hardness families:
//! - `0xc0` [`schnorr_secp::SchnorrSecp256k1Suite`] (`secp256k1` BIP-340 Schnorr)
//! - `0xc2` [`lattice_pqc::MlDsa44Suite`] (FIPS 204 `ML-DSA-44`)
//! - `0xc4` [`hash_slh::SlhDsaSha2_128sSuite`] (FIPS 205 `SLH-DSA-SHA2-128s`)

pub mod error;
pub mod hash_slh;
pub mod lattice_pqc;
pub mod schnorr_secp;
pub mod suite;
pub mod tagged_hash;

pub use error::PrimitiveError;
pub use hash_slh::SlhDsaSha2_128sSuite;
pub use lattice_pqc::MlDsa44Suite;
pub use schnorr_secp::SchnorrSecp256k1Suite;
pub use suite::{
    AgileCryptoSuite, DerivedKeypair, HardnessAssumption, SecretKeyBytes, SignContext,
    StatefulParams, SuiteLifecycleState,
};
pub use tagged_hash::{
    compute_pk_commitment, derive_keygen_seed, sha256_backend_info, tagged_hash, tagged_hash_parts,
    KEYGEN_DOMAIN_PREFIX, TAG_BITAGILE_PK, TAG_TAPBRANCH, TAG_TAPLEAF,
};
