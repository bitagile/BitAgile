use hmac::{Hmac, Mac};
use k256::elliptic_curve::group::prime::PrimeCurveAffine;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{AffinePoint, ProjectivePoint, Scalar, U256};
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

pub const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
pub const TEST_PASSPHRASE: &str = "";
#[allow(dead_code)]
pub const BIP86_PATH_STR: &str = "m/86'/0'/0'/0/0";
pub const BIP86_PATH: [u32; 5] = [0x8000_0056, 0x8000_0000, 0x8000_0000, 0, 0];

// Official BIP-86 test vector for "abandon ... about" (empty passphrase), path m/86'/0'/0'/0/0
#[allow(dead_code)]
pub const BIP86_EXPECTED_SEED_HEX: &str =
    "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";
#[allow(dead_code)]
pub const BIP86_EXPECTED_INTERNAL_X_HEX: &str =
    "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115";
#[allow(dead_code)]
pub const BIP86_EXPECTED_OUTPUT_Q_HEX: &str =
    "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c";

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SeedLiftVariant {
    C1Seed,
    C2Mnemonic,
    C2Pbkdf(u32),
}

impl SeedLiftVariant {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "C1-seed" | "c1-seed" => Ok(Self::C1Seed),
            "C2-mnemonic" | "c2-mnemonic" => Ok(Self::C2Mnemonic),
            other => {
                if let Some(rest) = other
                    .strip_prefix("C2-pbkdf-")
                    .or_else(|| other.strip_prefix("c2-pbkdf-"))
                {
                    let iters: u32 = rest
                        .parse()
                        .map_err(|_| format!("invalid PBKDF2 iteration count in '{other}'"))?;
                    if iters == 0 {
                        return Err("PBKDF2 iteration count must be >= 1".to_string());
                    }
                    Ok(Self::C2Pbkdf(iters))
                } else {
                    Err(format!(
                        "unknown Seed-Lifting variant '{other}'; expected C1-seed, C2-mnemonic, or C2-pbkdf-N"
                    ))
                }
            }
        }
    }

    pub fn canonical_name(self) -> String {
        match self {
            Self::C1Seed => "C1-seed".to_string(),
            Self::C2Mnemonic => "C2-mnemonic".to_string(),
            Self::C2Pbkdf(n) => format!("C2-pbkdf-{n}"),
        }
    }

    pub fn is_non_standard(self) -> bool {
        matches!(self, Self::C2Pbkdf(n) if n != 2048)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SeedLiftWitness {
    Seed(Vec<u8>),
    Mnemonic {
        mnemonic: String,
        passphrase: String,
        pbkdf2_iters: u32,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SeedLiftInput {
    pub witness: SeedLiftWitness,
    pub path: Vec<u32>,
    pub target_output_key: [u8; 32],
    pub sighash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedLiftJournal {
    pub target_output_key: [u8; 32],
    pub sighash: [u8; 32],
    pub path: Vec<u32>,
}

pub fn decode_seed_lift_journal(raw: &[u8]) -> Result<SeedLiftJournal, String> {
    if raw.len() < 68 {
        return Err(format!("seed_lift journal too short: {} bytes", raw.len()));
    }
    let mut target_output_key = [0u8; 32];
    target_output_key.copy_from_slice(&raw[0..32]);
    let mut sighash = [0u8; 32];
    sighash.copy_from_slice(&raw[32..64]);
    let path_len = u32::from_le_bytes(raw[64..68].try_into().unwrap()) as usize;
    let expected_len = 68 + path_len * 4;
    if raw.len() != expected_len {
        return Err(format!(
            "seed_lift journal length mismatch: got {}, expected {} for path_len={}",
            raw.len(),
            expected_len,
            path_len
        ));
    }
    let mut path = Vec::with_capacity(path_len);
    for i in 0..path_len {
        let off = 68 + i * 4;
        path.push(u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()));
    }
    Ok(SeedLiftJournal {
        target_output_key,
        sighash,
        path,
    })
}

pub fn placeholder_sighash() -> [u8; 32] {
    let digest = Sha256::digest(b"bitagile-p1b-rescue-sighash-v1");
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn derive_seed_from_mnemonic(mnemonic: &str, passphrase: &str, iters: u32) -> [u8; 64] {
    let mut salt = Vec::with_capacity(8 + passphrase.len());
    salt.extend_from_slice(b"mnemonic");
    salt.extend_from_slice(passphrase.as_bytes());
    let mut seed = [0u8; 64];
    pbkdf2_hmac::<Sha512>(mnemonic.as_bytes(), &salt, iters, &mut seed);
    seed
}

fn scalar_from_be_bytes_strict(bytes: &[u8; 32]) -> Scalar {
    let uint = U256::from_be_slice(bytes);
    let s = <Scalar as Reduce<U256>>::reduce(uint);
    assert!(!bool::from(s.is_zero()), "derived BIP-32/TapTweak scalar is zero");
    s
}

fn tagged_hash_taptweak(x_only_pubkey: &[u8; 32]) -> [u8; 32] {
    let tag_hash = Sha256::digest(b"TapTweak");
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(x_only_pubkey);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Derives `(internal_key_x, output_key_q)` for BIP-32 path + BIP-341 key-path-only TapTweak.
pub fn derive_bip86_output_key(seed: &[u8; 64], path: &[u32]) -> ([u8; 32], [u8; 32]) {
    type HmacSha512 = Hmac<Sha512>;

    // 1. Master key: HMAC-SHA512("Bitcoin seed", seed)
    let mut mac = HmacSha512::new_from_slice(b"Bitcoin seed").expect("HMAC key");
    mac.update(seed);
    let i_master = mac.finalize().into_bytes();
    let mut k_bytes = [0u8; 32];
    k_bytes.copy_from_slice(&i_master[0..32]);
    let mut chain_code = [0u8; 32];
    chain_code.copy_from_slice(&i_master[32..64]);

    let mut k = scalar_from_be_bytes_strict(&k_bytes);

    // 2. Child derivation along `path`
    for &index in path {
        let mut mac = HmacSha512::new_from_slice(&chain_code).expect("HMAC key");
        if index >= 0x8000_0000 {
            // Hardened child: 0x00 || ser256(k) || ser32(index)
            mac.update(&[0x00]);
            mac.update(k.to_bytes().as_slice());
        } else {
            // Normal child: serP(k*G) || ser32(index)
            let pub_point = (ProjectivePoint::GENERATOR * k).to_affine();
            let encoded = pub_point.to_encoded_point(true);
            mac.update(encoded.as_bytes());
        }
        mac.update(&index.to_be_bytes());
        let i_child = mac.finalize().into_bytes();
        let mut il = [0u8; 32];
        il.copy_from_slice(&i_child[0..32]);
        let il_scalar = scalar_from_be_bytes_strict(&il);
        k += il_scalar;
        assert!(!bool::from(k.is_zero()), "derived child scalar is zero");
        chain_code.copy_from_slice(&i_child[32..64]);
    }

    // 3. Internal key P = k * G; lift_x(x(P)) selects even-Y representative for BIP-341
    let mut p_affine: AffinePoint = (ProjectivePoint::GENERATOR * k).to_affine();
    let p_encoded = p_affine.to_encoded_point(true);
    let p_bytes = p_encoded.as_bytes();
    assert_eq!(p_bytes.len(), 33);
    if p_bytes[0] == 0x03 {
        p_affine = -p_affine;
    }
    let mut internal_x = [0u8; 32];
    internal_x.copy_from_slice(&p_bytes[1..33]);

    // 4. BIP-341 key-path-only tweak: Q = P_even + H_TapTweak(x(P)) * G
    let tweak_bytes = tagged_hash_taptweak(&internal_x);
    let tweak_scalar = scalar_from_be_bytes_strict(&tweak_bytes);
    let q_proj = ProjectivePoint::from(p_affine) + (ProjectivePoint::GENERATOR * tweak_scalar);
    let q_affine = q_proj.to_affine();
    assert!(!bool::from(q_affine.is_identity()), "output key Q is point at infinity");
    let q_encoded = q_affine.to_encoded_point(true);
    let mut output_q = [0u8; 32];
    output_q.copy_from_slice(&q_encoded.as_bytes()[1..33]);

    (internal_x, output_q)
}

pub fn build_input(variant: SeedLiftVariant) -> SeedLiftInput {
    let path = BIP86_PATH.to_vec();
    let sighash = placeholder_sighash();
    match variant {
        SeedLiftVariant::C1Seed => {
            let seed = derive_seed_from_mnemonic(TEST_MNEMONIC, TEST_PASSPHRASE, 2048);
            let (_internal_x, output_q) = derive_bip86_output_key(&seed, &path);
            SeedLiftInput {
                witness: SeedLiftWitness::Seed(seed.to_vec()),
                path,
                target_output_key: output_q,
                sighash,
            }
        }
        SeedLiftVariant::C2Mnemonic => {
            let seed = derive_seed_from_mnemonic(TEST_MNEMONIC, TEST_PASSPHRASE, 2048);
            let (_internal_x, output_q) = derive_bip86_output_key(&seed, &path);
            SeedLiftInput {
                witness: SeedLiftWitness::Mnemonic {
                    mnemonic: TEST_MNEMONIC.to_string(),
                    passphrase: TEST_PASSPHRASE.to_string(),
                    pbkdf2_iters: 2048,
                },
                path,
                target_output_key: output_q,
                sighash,
            }
        }
        SeedLiftVariant::C2Pbkdf(iters) => {
            let seed = derive_seed_from_mnemonic(TEST_MNEMONIC, TEST_PASSPHRASE, iters);
            let (_internal_x, output_q) = derive_bip86_output_key(&seed, &path);
            SeedLiftInput {
                witness: SeedLiftWitness::Mnemonic {
                    mnemonic: TEST_MNEMONIC.to_string(),
                    passphrase: TEST_PASSPHRASE.to_string(),
                    pbkdf2_iters: iters,
                },
                path,
                target_output_key: output_q,
                sighash,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip86_test_vector_matches_native() {
        let seed = derive_seed_from_mnemonic(TEST_MNEMONIC, TEST_PASSPHRASE, 2048);
        assert_eq!(hex::encode(seed), BIP86_EXPECTED_SEED_HEX);

        let (internal_x, output_q) = derive_bip86_output_key(&seed, &BIP86_PATH);
        assert_eq!(hex::encode(internal_x), BIP86_EXPECTED_INTERNAL_X_HEX);
        assert_eq!(hex::encode(output_q), BIP86_EXPECTED_OUTPUT_Q_HEX);
    }

    #[test]
    fn flipped_seed_bit_changes_output_key() {
        let mut seed = derive_seed_from_mnemonic(TEST_MNEMONIC, TEST_PASSPHRASE, 2048);
        let (_ix0, q0) = derive_bip86_output_key(&seed, &BIP86_PATH);
        seed[0] ^= 0x01;
        let (_ix1, q1) = derive_bip86_output_key(&seed, &BIP86_PATH);
        assert_ne!(q0, q1);
    }
}
