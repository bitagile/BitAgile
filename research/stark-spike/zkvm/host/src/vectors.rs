use ml_dsa::{
    B32, EncodedVerifyingKey, Keypair, MlDsa44, Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct VerifyItem {
    pub pk: Vec<u8>,
    pub msg: [u8; 32],
    pub sig: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct GuestInput {
    pub items: Vec<VerifyItem>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct GuestJournal {
    pub n: u32,
    pub item_hashes: Vec<[u8; 32]>,
    pub all_valid: bool,
}

pub const MLDSA44_PK_BYTES: usize = 1312;
pub const MLDSA44_SIG_BYTES: usize = 2420;
pub const MLDSA44_NATIVE_WITNESS_BYTES: usize = MLDSA44_PK_BYTES + MLDSA44_SIG_BYTES; // 3,732 B

/// Generate deterministic ML-DSA-44 test vector `i` (`0..16`) per P1a PRD R2:
/// - seed `xi = SHA256("bitagile-spike-A" || i)`
/// - message `msg = SHA256("bitagile-spike-msg" || i)`
/// - deterministic FIPS 204 signing with empty context string
pub fn generate_vector(i: u8) -> VerifyItem {
    let mut seed_hasher = Sha256::new();
    seed_hasher.update(b"bitagile-spike-A");
    seed_hasher.update([i]);
    let seed_bytes: [u8; 32] = seed_hasher.finalize().into();
    let xi: B32 = seed_bytes.into();

    let mut msg_hasher = Sha256::new();
    msg_hasher.update(b"bitagile-spike-msg");
    msg_hasher.update([i]);
    let msg: [u8; 32] = msg_hasher.finalize().into();

    let sk = SigningKey::<MlDsa44>::from_seed(&xi);
    let vk = sk.verifying_key();
    let sig = sk
        .expanded_key()
        .sign_deterministic(&msg, &[])
        .expect("deterministic ML-DSA-44 signing failed");

    let pk_vec = vk.encode().as_slice().to_vec();
    let sig_vec = sig.encode().as_slice().to_vec();
    assert_eq!(pk_vec.len(), MLDSA44_PK_BYTES);
    assert_eq!(sig_vec.len(), MLDSA44_SIG_BYTES);

    VerifyItem {
        pk: pk_vec,
        msg,
        sig: sig_vec,
    }
}

pub fn generate_batch(n: usize) -> GuestInput {
    assert!((1..=16).contains(&n), "n must be between 1 and 16");
    let items = (0..n as u8).map(generate_vector).collect();
    GuestInput { items }
}

pub fn expected_item_hash(item: &VerifyItem) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&item.pk);
    h.update(item.msg);
    h.finalize().into()
}

pub fn expected_hashes(input: &GuestInput) -> Vec<[u8; 32]> {
    input.items.iter().map(expected_item_hash).collect()
}

#[allow(dead_code)]
pub fn verify_item_native(item: &VerifyItem) -> bool {
    let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa44>::try_from(item.pk.as_slice()) else {
        return false;
    };
    let Ok(sig) = Signature::<MlDsa44>::try_from(item.sig.as_slice()) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa44>::decode(&enc_vk);
    vk.verify_with_context(&item.msg, &[], &sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_16_vectors_deterministic_and_verify_natively() {
        let batch1 = generate_batch(16);
        let batch2 = generate_batch(16);
        for i in 0..16 {
            assert_eq!(batch1.items[i].pk, batch2.items[i].pk);
            assert_eq!(batch1.items[i].msg, batch2.items[i].msg);
            assert_eq!(batch1.items[i].sig, batch2.items[i].sig);
            assert!(
                verify_item_native(&batch1.items[i]),
                "native verification failed for vector {i}"
            );

            let mut tampered = batch1.items[i].clone();
            tampered.sig[0] ^= 0x01;
            assert!(
                !verify_item_native(&tampered),
                "tampered signature unexpectedly verified for vector {i}"
            );
        }
    }
}
