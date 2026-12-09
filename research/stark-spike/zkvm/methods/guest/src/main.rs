use ml_dsa::{EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};
use risc0_zkvm::guest::env;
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

fn verify_one(item: &VerifyItem) -> bool {
    let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa44>::try_from(item.pk.as_slice()) else {
        return false;
    };
    let Ok(sig) = Signature::<MlDsa44>::try_from(item.sig.as_slice()) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa44>::decode(&enc_vk);
    vk.verify_with_context(&item.msg, &[], &sig)
}

fn main() {
    let input: GuestInput = env::read();
    let n = input.items.len() as u32;
    let mut journal_bytes = Vec::with_capacity(4 + input.items.len() * 32 + 1);
    journal_bytes.extend_from_slice(&n.to_le_bytes());

    let mut all_valid = true;
    for item in &input.items {
        let mut h = Sha256::new();
        h.update(&item.pk);
        h.update(item.msg);
        let digest: [u8; 32] = h.finalize().into();
        journal_bytes.extend_from_slice(&digest);

        if !verify_one(item) {
            all_valid = false;
        }
    }

    journal_bytes.push(u8::from(all_valid));
    env::commit_slice(&journal_bytes);
}
