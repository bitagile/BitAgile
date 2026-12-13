use sha2::{Digest, Sha256};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use zeroize::Zeroizing;

/// BIP-341 / BIP-360 leaf hash domain tag.
pub const TAG_TAPLEAF: &[u8] = b"TapLeaf";

/// BIP-341 / BIP-360 branch hash domain tag.
pub const TAG_TAPBRANCH: &[u8] = b"TapBranch";

/// BitAgile public-key commitment domain tag (Spec 01 §2.1).
pub const TAG_BITAGILE_PK: &[u8] = b"BitAgile/PK";

/// Domain-separation prefix for BIP-AgileHD seed expansion (Spec 01 §3.2).
///
/// Exactly 18 ASCII bytes without length prefix or terminator.
pub const KEYGEN_DOMAIN_PREFIX: &[u8] = b"BitAgile-KeyGen-v1";

/// Computes a BIP-340-style tagged hash:
/// `SHA256(SHA256(tag) || SHA256(tag) || payload)`.
#[must_use]
pub fn tagged_hash(tag: &[u8], payload: &[u8]) -> [u8; 32] {
    tagged_hash_parts(tag, &[payload])
}

/// Computes a BIP-340-style tagged hash over multiple payload slices without
/// concatenating them into an intermediate heap allocation.
#[must_use]
pub fn tagged_hash_parts(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag);
    let mut hasher = Sha256::new();
    Digest::update(&mut hasher, tag_hash);
    Digest::update(&mut hasher, tag_hash);
    for part in parts {
        Digest::update(&mut hasher, part);
    }
    hasher.finalize().into()
}

/// Computes `pk_commitment = TaggedHash("BitAgile/PK", alg_tag || raw_public_key)`
/// per Spec 01 §2.1.
#[must_use]
pub fn compute_pk_commitment(alg_tag: u8, raw_public_key: &[u8]) -> [u8; 32] {
    let tag_byte = [alg_tag];
    tagged_hash_parts(TAG_BITAGILE_PK, &[&tag_byte, raw_public_key])
}

/// Expands a 32-byte leaf entropy into a fixed-length keygen seed using
/// `SHAKE256("BitAgile-KeyGen-v1" || suite_id || alg_tag || leaf_entropy_32)`
/// per Spec 01 §3.2.
///
/// The returned buffer is wrapped in [`Zeroizing`] so intermediate seed bytes
/// are wiped on drop.
#[must_use]
pub fn derive_keygen_seed<const N: usize>(
    suite_id: u8,
    alg_tag: u8,
    leaf_entropy: &[u8; 32],
) -> Zeroizing<[u8; N]> {
    let mut hasher = Shake256::default();
    hasher.update(KEYGEN_DOMAIN_PREFIX);
    hasher.update(&[suite_id, alg_tag]);
    hasher.update(leaf_entropy);
    let mut reader = hasher.finalize_xof();
    let mut out = Zeroizing::new([0u8; N]);
    reader.read(out.as_mut());
    out
}

/// Returns the compile-time `sha2` SHA-256 compression backend descriptor.
///
/// - On `x86_64` / `x86`: `"x86_64-shani-cpufeatures"` (runtime `SHA-NI` detection with portable fallback).
/// - On `aarch64` (`sha2/asm-aarch64` enabled): `"aarch64-sha2-asm-cpufeatures"` (runtime ARMv8 `+sha2` detection with portable fallback).
/// - Other architectures: `"portable-soft"`.
#[must_use]
pub const fn sha256_backend_info() -> &'static str {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        "x86_64-shani-cpufeatures"
    }
    #[cfg(target_arch = "aarch64")]
    {
        "aarch64-sha2-asm-cpufeatures"
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
    {
        "portable-soft"
    }
}
