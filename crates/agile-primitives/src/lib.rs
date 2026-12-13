#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

//! `agile-primitives`: deterministic, integer-only cryptographic signature
//! suites for BitAgile v1 (`Spec 01` Draft v0.3.1 / ADR 0002).
//!
//! Exposes three orthogonal hardness families:
//! - `0xc0` [`schnorr_secp::SchnorrSecp256k1Suite`] (`secp256k1` BIP-340 Schnorr)
//! - `0xc8` [`lattice_pqc::MlDsa44Suite`] (FIPS 204 `ML-DSA-44`, `suite_family_id = 0x01`)
//! - `0xca` [`hash_slh::SlhDsaSha2_128sSuite`] (FIPS 205 `SLH-DSA-SHA2-128s`, `suite_family_id = 0x02`)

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
    KEYGEN_DOMAIN_PREFIX, SUITE_FAMILY_ID_HASH, SUITE_FAMILY_ID_LATTICE, TAG_BITAGILE_PK,
    TAG_TAPBRANCH, TAG_TAPLEAF,
};
