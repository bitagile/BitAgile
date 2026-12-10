use hmac::{Hmac, Mac};
use k256::elliptic_curve::group::prime::PrimeCurveAffine;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{AffinePoint, ProjectivePoint, Scalar, U256};
use pbkdf2::pbkdf2_hmac;
use risc0_zkvm::guest::env;
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha512};

#[derive(Deserialize)]
enum SeedLiftWitness {
    Seed(Vec<u8>),
    Mnemonic {
        mnemonic: String,
        passphrase: String,
        pbkdf2_iters: u32,
    },
}

#[derive(Deserialize)]
struct SeedLiftInput {
    witness: SeedLiftWitness,
    path: Vec<u32>,
    target_output_key: [u8; 32],
    sighash: [u8; 32],
}

fn scalar_from_be_bytes_strict(bytes: &[u8; 32]) -> Scalar {
    let uint = U256::from_be_slice(bytes);
    let s = <Scalar as Reduce<U256>>::reduce(uint);
    assert!(!bool::from(s.is_zero()), "derived scalar is zero");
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

fn main() {
    type HmacSha512 = Hmac<Sha512>;

    let input: SeedLiftInput = env::read();
    assert!(
        input.path.iter().any(|&idx| idx >= 0x8000_0000),
        "derivation path must include at least one hardened step"
    );

    let seed: [u8; 64] = match &input.witness {
        SeedLiftWitness::Seed(s) => {
            assert_eq!(s.len(), 64, "BIP-39 seed must be 64 bytes");
            let mut out = [0u8; 64];
            out.copy_from_slice(s);
            out
        }
        SeedLiftWitness::Mnemonic {
            mnemonic,
            passphrase,
            pbkdf2_iters,
        } => {
            assert!(*pbkdf2_iters >= 1, "pbkdf2_iters must be >= 1");
            let mut salt = Vec::with_capacity(8 + passphrase.len());
            salt.extend_from_slice(b"mnemonic");
            salt.extend_from_slice(passphrase.as_bytes());
            let mut out = [0u8; 64];
            pbkdf2_hmac::<Sha512>(mnemonic.as_bytes(), &salt, *pbkdf2_iters, &mut out);
            out
        }
    };

    // 1. Master key via HMAC-SHA512("Bitcoin seed", seed)
    let mut mac = HmacSha512::new_from_slice(b"Bitcoin seed").expect("HMAC key");
    mac.update(&seed);
    let i_master = mac.finalize().into_bytes();
    let mut k_bytes = [0u8; 32];
    k_bytes.copy_from_slice(&i_master[0..32]);
    let mut chain_code = [0u8; 32];
    chain_code.copy_from_slice(&i_master[32..64]);

    let mut k = scalar_from_be_bytes_strict(&k_bytes);

    // 2. BIP-32 child derivation along input.path (e.g. m/86'/0'/0'/0/0)
    for &index in &input.path {
        let mut mac = HmacSha512::new_from_slice(&chain_code).expect("HMAC key");
        if index >= 0x8000_0000 {
            mac.update(&[0x00]);
            mac.update(&k.to_bytes()[..]);
        } else {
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

    // 3. Internal key P = k * G (normalized to even Y per BIP-341)
    let mut p_affine: AffinePoint = (ProjectivePoint::GENERATOR * k).to_affine();
    let p_encoded = p_affine.to_encoded_point(true);
    let p_bytes = p_encoded.as_bytes();
    if p_bytes[0] == 0x03 {
        p_affine = -p_affine;
    }
    let mut internal_x = [0u8; 32];
    internal_x.copy_from_slice(&p_bytes[1..33]);

    // 4. BIP-341 key-path-only tweak: Q = P_even + H_TapTweak(x(P)) * G
    let tweak_bytes = tagged_hash_taptweak(&internal_x);
    let tweak_scalar = scalar_from_be_bytes_strict(&tweak_bytes);
    let q_affine =
        (ProjectivePoint::from(p_affine) + (ProjectivePoint::GENERATOR * tweak_scalar)).to_affine();
    assert!(!bool::from(q_affine.is_identity()), "output key Q is identity");
    let q_encoded = q_affine.to_encoded_point(true);
    let mut output_q = [0u8; 32];
    output_q.copy_from_slice(&q_encoded.as_bytes()[1..33]);

    // 5. Assert x(Q) == target_output_key
    assert_eq!(
        output_q, input.target_output_key,
        "derived Taproot output key Q does not match target_output_key"
    );

    // 6. Commit (target_output_key, sighash, path) to the journal
    let mut journal = Vec::with_capacity(68 + input.path.len() * 4);
    journal.extend_from_slice(&input.target_output_key);
    journal.extend_from_slice(&input.sighash);
    journal.extend_from_slice(&(input.path.len() as u32).to_le_bytes());
    for &idx in &input.path {
        journal.extend_from_slice(&idx.to_le_bytes());
    }
    env::commit_slice(&journal);
}
