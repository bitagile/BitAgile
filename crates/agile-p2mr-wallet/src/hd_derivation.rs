use std::fmt;

use agile_primitives::{
    AgileCryptoSuite, DerivedKeypair, MlDsa44Suite, SchnorrSecp256k1Suite, SlhDsaSha2_128sSuite,
};
use hmac::{Hmac, Mac};
use secp256k1::{Scalar, SecretKey};
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::error::AgileWalletError;
use crate::p2mr_tree::{P2mrTree, P2mrTreeBuilder};

type HmacSha512 = Hmac<Sha512>;

/// Bit 31 mask marking a hardened BIP-32 child index (`index >= 2^31`).
pub const HARDENED_BIT: u32 = 0x8000_0000;

/// Provisional `BIP-AgileHD` purpose (`360'`, Spec 01 §3.1).
pub const PURPOSE_BITAGILE_HARDENED: u32 = 360 | HARDENED_BIT;

/// BIP-32 master HMAC key (`"Bitcoin seed"`).
const BIP32_MASTER_HMAC_KEY: &[u8] = b"Bitcoin seed";

/// BIP-39 PBKDF2 iteration count (`2048`).
const BIP39_PBKDF2_ROUNDS: u32 = 2_048;

/// Target Bitcoin network for `BIP-AgileHD` `coin_type'` and Witness v2 `Bech32m` HRP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgileNetwork {
    /// Bitcoin mainnet (`coin_type' = 0'`, HRP `"bc"` -> `bc1z...`).
    Mainnet,
    /// Bitcoin testnet (`coin_type' = 1'`, HRP `"tb"` -> `tb1z...`).
    Testnet,
    /// Bitcoin signet (`coin_type' = 1'`, HRP `"tb"` -> `tb1z...`).
    Signet,
    /// Bitcoin regtest (`coin_type' = 1'`, HRP `"bcrt"` -> `bcrt1z...`).
    Regtest,
}

impl AgileNetwork {
    /// Hardened BIP-32 `coin_type'` (`0'` for Mainnet, `1'` for Testnet/Signet/Regtest).
    #[must_use]
    pub const fn coin_type_hardened(self) -> u32 {
        match self {
            Self::Mainnet => HARDENED_BIT,
            Self::Testnet | Self::Signet | Self::Regtest => 1 | HARDENED_BIT,
        }
    }

    /// BIP-350 `Bech32m` human-readable part (`"bc"`, `"tb"`, or `"bcrt"`).
    #[must_use]
    pub const fn bech32_hrp(self) -> &'static str {
        match self {
            Self::Mainnet => "bc",
            Self::Testnet | Self::Signet => "tb",
            Self::Regtest => "bcrt",
        }
    }
}

/// Orthogonal cryptographic `suite_family'` branch under `BIP-AgileHD` (Spec 01 §3.1 v0.3.0).
///
/// Branch `3'` is reserved and unused in v1 (ADR 0001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuiteFamily {
    /// `0'`: `secp256k1` classical Schnorr (`0xc0`).
    ClassicalSchnorr = 0,
    /// `1'`: structured lattice (`ML-DSA`, `0xc2`).
    StructuredLattice = 1,
    /// `2'`: symmetric hash-only (`SLH-DSA`, `0xc4`).
    SymmetricHash = 2,
}

impl SuiteFamily {
    /// Returns the hardened BIP-32 child index (`0'`, `1'`, or `2'`).
    #[must_use]
    pub const fn hardened_index(self) -> u32 {
        (self as u32) | HARDENED_BIT
    }

    /// Parses a hardened `suite_family'` child index, rejecting unhardened or reserved `3'`.
    pub const fn from_hardened_index(raw: u32) -> Result<Self, AgileWalletError> {
        if (raw & HARDENED_BIT) == 0 {
            return Err(AgileWalletError::UnhardenedDerivationForbidden);
        }
        match raw & !HARDENED_BIT {
            0 => Ok(Self::ClassicalSchnorr),
            1 => Ok(Self::StructuredLattice),
            2 => Ok(Self::SymmetricHash),
            3 => Err(AgileWalletError::ReservedSuiteFamily(3)),
            _ => Err(AgileWalletError::InvalidDerivationPath(
                "unknown suite_family' index",
            )),
        }
    }
}

/// Address role level (`role'`) in `BIP-AgileHD` (Spec 01 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyRole {
    /// `0'`: external receive addresses.
    ExternalReceive = 0,
    /// `1'`: internal change addresses.
    InternalChange = 1,
    /// `2'`: emergency circuit-breaker rescue destination.
    EmergencyRescue = 2,
}

impl KeyRole {
    /// Returns the hardened BIP-32 child index (`0'`, `1'`, or `2'`).
    #[must_use]
    pub const fn hardened_index(self) -> u32 {
        (self as u32) | HARDENED_BIT
    }

    /// Parses a hardened `role'` child index.
    pub const fn from_hardened_index(raw: u32) -> Result<Self, AgileWalletError> {
        if (raw & HARDENED_BIT) == 0 {
            return Err(AgileWalletError::UnhardenedDerivationForbidden);
        }
        match raw & !HARDENED_BIT {
            0 => Ok(Self::ExternalReceive),
            1 => Ok(Self::InternalChange),
            2 => Ok(Self::EmergencyRescue),
            _ => Err(AgileWalletError::InvalidDerivationPath(
                "unknown role' index",
            )),
        }
    }
}

/// Converts a logical index (`< 2^31`) into a hardened BIP-32 child index (`index | 0x8000_0000`).
pub const fn harden_index(logical_index: u32) -> Result<u32, AgileWalletError> {
    if (logical_index & HARDENED_BIT) != 0 {
        return Err(AgileWalletError::IndexOutOfRange(logical_index));
    }
    Ok(logical_index | HARDENED_BIT)
}

/// Validated all-hardened 6-level `BIP-AgileHD` derivation path:
/// `m / 360' / coin_type' / account' / suite_family' / role' / address_index'`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgileDerivationPath {
    indices: [u32; 6],
}

impl AgileDerivationPath {
    /// Constructs a path from raw BIP-32 child indices, requiring every level to have
    /// `HARDENED_BIT` (`>= 0x8000_0000`) set.
    pub fn from_hardened_components(
        purpose: u32,
        coin_type: u32,
        account: u32,
        suite_family: u32,
        role: u32,
        address_index: u32,
    ) -> Result<Self, AgileWalletError> {
        let indices = [
            purpose,
            coin_type,
            account,
            suite_family,
            role,
            address_index,
        ];
        if indices.iter().any(|&i| (i & HARDENED_BIT) == 0) {
            return Err(AgileWalletError::UnhardenedDerivationForbidden);
        }
        if purpose != PURPOSE_BITAGILE_HARDENED {
            return Err(AgileWalletError::InvalidDerivationPath(
                "purpose' must be 360'",
            ));
        }
        let coin_unhardened = coin_type & !HARDENED_BIT;
        if coin_unhardened > 1 {
            return Err(AgileWalletError::InvalidDerivationPath(
                "coin_type' must be 0' or 1'",
            ));
        }
        let _ = SuiteFamily::from_hardened_index(suite_family)?;
        let _ = KeyRole::from_hardened_index(role)?;
        Ok(Self { indices })
    }

    /// Constructs a `BIP-AgileHD` path from logical (`< 2^31`) `account` and `address_index` values.
    pub fn new(
        network: AgileNetwork,
        account: u32,
        suite_family: SuiteFamily,
        role: KeyRole,
        address_index: u32,
    ) -> Result<Self, AgileWalletError> {
        let account_h = harden_index(account)?;
        let addr_h = harden_index(address_index)?;
        Ok(Self {
            indices: [
                PURPOSE_BITAGILE_HARDENED,
                network.coin_type_hardened(),
                account_h,
                suite_family.hardened_index(),
                role.hardened_index(),
                addr_h,
            ],
        })
    }

    /// Returns the 6 hardened BIP-32 child indices.
    #[must_use]
    pub const fn as_slice(&self) -> &[u32; 6] {
        &self.indices
    }
}

/// Derives a 64-byte BIP-39 binary seed from a space-separated mnemonic and passphrase
/// using `PBKDF2-HMAC-SHA512` (`2048` iterations, salt = `"mnemonic" || passphrase`).
///
/// Returned buffer is wrapped in [`Zeroizing`].
#[must_use]
pub fn mnemonic_to_bip39_seed(mnemonic: &str, passphrase: &str) -> Zeroizing<[u8; 64]> {
    let normalized_mnemonic = Zeroizing::new(
        mnemonic
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .into_bytes(),
    );
    let mut salt = Zeroizing::new(Vec::with_capacity(8 + passphrase.len()));
    salt.extend_from_slice(b"mnemonic");
    salt.extend_from_slice(passphrase.as_bytes());

    // RFC 2898 PBKDF2-HMAC-SHA512 for dkLen = 64 (single 64-byte block, block_index = 1).
    let mut prf_init =
        HmacSha512::new_from_slice(&normalized_mnemonic).expect("HMAC-SHA512 accepts any key size");
    prf_init.update(&salt);
    prf_init.update(&1u32.to_be_bytes());
    let mut u = Zeroizing::new([0u8; 64]);
    u.copy_from_slice(&prf_init.finalize().into_bytes());

    let mut dk = Zeroizing::new(*u);
    for _ in 1..BIP39_PBKDF2_ROUNDS {
        let mut prf = HmacSha512::new_from_slice(&normalized_mnemonic)
            .expect("HMAC-SHA512 accepts any key size");
        prf.update(u.as_ref());
        let next = prf.finalize().into_bytes();
        u.copy_from_slice(&next);
        for (acc, &byte) in dk.iter_mut().zip(u.iter()) {
            *acc ^= byte;
        }
    }
    dk
}

/// Zeroized BIP-32 extended private node `(ser256(k), chain_code)` with redacted `Debug`.
#[derive(Clone)]
pub struct DerivedHardenedNode {
    secret_key: Zeroizing<[u8; 32]>,
    chain_code: Zeroizing<[u8; 32]>,
}

impl DerivedHardenedNode {
    /// 32-byte big-endian private scalar `ser256(k)` (`leaf_entropy_32` at leaf depth).
    #[must_use]
    pub fn secret_key_bytes(&self) -> &[u8; 32] {
        &self.secret_key
    }

    /// 32-byte BIP-32 chain code.
    #[must_use]
    pub fn chain_code_bytes(&self) -> &[u8; 32] {
        &self.chain_code
    }
}

impl fmt::Debug for DerivedHardenedNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<REDACTED>")
    }
}

/// Zeroized BIP-32 root extended key enforcing hardened-only `CKDpriv` derivation.
#[derive(Clone)]
pub struct MasterExtendedSeed {
    master_secret: Zeroizing<[u8; 32]>,
    master_chain_code: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for MasterExtendedSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<REDACTED>")
    }
}

impl MasterExtendedSeed {
    /// Initializes a BIP-32 master extended key from a 64-byte BIP-39 seed.
    pub fn from_bip39_seed(seed: &[u8; 64]) -> Result<Self, AgileWalletError> {
        Self::from_seed_bytes(seed)
    }

    /// Initializes a BIP-32 master extended key from a BIP-32 seed (`16..=64` bytes).
    ///
    /// Computes `I = HMAC-SHA512(key = "Bitcoin seed", data = seed)` and validates
    /// `0 < parse256(I_L) < n` per BIP-32.
    pub fn from_seed_bytes(seed: &[u8]) -> Result<Self, AgileWalletError> {
        if seed.len() < 16 || seed.len() > 64 {
            return Err(AgileWalletError::InvalidKeyMaterial(
                "BIP-32 seed length must be between 16 and 64 bytes",
            ));
        }
        let mut mac =
            HmacSha512::new_from_slice(BIP32_MASTER_HMAC_KEY).expect("valid fixed HMAC key");
        mac.update(seed);
        let i_full: Zeroizing<[u8; 64]> = Zeroizing::new(mac.finalize().into_bytes().into());

        let mut master_secret = Zeroizing::new([0u8; 32]);
        let mut master_chain_code = Zeroizing::new([0u8; 32]);
        master_secret.copy_from_slice(&i_full[0..32]);
        master_chain_code.copy_from_slice(&i_full[32..64]);

        // Reject I_L == 0 or I_L >= secp256k1 curve order n.
        let _ = SecretKey::from_slice(master_secret.as_ref()).map_err(|_| {
            AgileWalletError::InvalidKeyMaterial("master secret key out of secp256k1 scalar range")
        })?;

        Ok(Self {
            master_secret,
            master_chain_code,
        })
    }

    /// Initializes a BIP-32 master extended key directly from a BIP-39 mnemonic and passphrase.
    pub fn from_mnemonic(mnemonic: &str, passphrase: &str) -> Result<Self, AgileWalletError> {
        let seed = mnemonic_to_bip39_seed(mnemonic, passphrase);
        Self::from_bip39_seed(&seed)
    }

    /// Traverses `raw_path` using standard BIP-32 `CKDpriv`, strictly rejecting any
    /// non-hardened index (`< 0x8000_0000`) with [`AgileWalletError::UnhardenedDerivationForbidden`].
    pub fn derive_hardened_node(
        &self,
        raw_path: &[u32],
    ) -> Result<DerivedHardenedNode, AgileWalletError> {
        if raw_path.iter().any(|&idx| (idx & HARDENED_BIT) == 0) {
            return Err(AgileWalletError::UnhardenedDerivationForbidden);
        }

        let mut current_sk = SecretKey::from_slice(self.master_secret.as_ref()).map_err(|_| {
            AgileWalletError::InvalidKeyMaterial("invalid stored master secret scalar")
        })?;
        let mut current_cc = Zeroizing::new(*self.master_chain_code);

        for &index in raw_path {
            let (next_sk, next_cc) = ckd_priv_hardened(&current_sk, &current_cc, index)?;
            current_sk = next_sk;
            *current_cc = *next_cc;
        }

        let mut sk_out = Zeroizing::new([0u8; 32]);
        sk_out.copy_from_slice(&current_sk.secret_bytes());
        Ok(DerivedHardenedNode {
            secret_key: sk_out,
            chain_code: current_cc,
        })
    }

    /// Derives the 32-byte `leaf_entropy_32` (`ser256(k)`) for a validated [`AgileDerivationPath`].
    pub fn derive_leaf_entropy(
        &self,
        path: &AgileDerivationPath,
    ) -> Result<Zeroizing<[u8; 32]>, AgileWalletError> {
        let node = self.derive_hardened_node(path.as_slice())?;
        Ok(Zeroizing::new(*node.secret_key_bytes()))
    }
}

/// Standard BIP-32 hardened `CKDpriv((k_par, c_par), index)` step (`index >= 0x8000_0000`).
///
/// If `parse256(I_L) >= n` or `k_child == 0`, advances to `index + 1` as specified by BIP-32.
fn ckd_priv_hardened(
    parent_sk: &SecretKey,
    parent_cc: &[u8; 32],
    index: u32,
) -> Result<(SecretKey, Zeroizing<[u8; 32]>), AgileWalletError> {
    if (index & HARDENED_BIT) == 0 {
        return Err(AgileWalletError::UnhardenedDerivationForbidden);
    }

    let mut current_idx = index;
    let parent_bytes = Zeroizing::new(parent_sk.secret_bytes());

    loop {
        let mut data = Zeroizing::new([0u8; 37]);
        data[0] = 0x00;
        data[1..33].copy_from_slice(parent_bytes.as_ref());
        data[33..37].copy_from_slice(&current_idx.to_be_bytes());

        let mut mac = HmacSha512::new_from_slice(parent_cc).expect("32-byte chain code is valid");
        mac.update(data.as_ref());
        let i_full: Zeroizing<[u8; 64]> = Zeroizing::new(mac.finalize().into_bytes().into());

        let mut i_l = Zeroizing::new([0u8; 32]);
        let mut i_r = Zeroizing::new([0u8; 32]);
        i_l.copy_from_slice(&i_full[0..32]);
        i_r.copy_from_slice(&i_full[32..64]);

        if let Ok(tweak) = Scalar::from_be_bytes(*i_l) {
            if let Ok(child_sk) = parent_sk.add_tweak(&tweak) {
                return Ok((child_sk, i_r));
            }
        }

        current_idx = current_idx
            .checked_add(1)
            .ok_or(AgileWalletError::InvalidKeyMaterial(
                "hardened BIP-32 child index overflowed",
            ))?;
    }
}

/// Complete multi-suite keypair bundle and Witness v2 `P2MR` output for one `(account', role', address_index')`.
#[derive(Clone)]
pub struct AddressKeyBundle {
    /// `0xc0` `secp256k1` Schnorr keypair (`suite_family' = 0'`).
    pub schnorr: DerivedKeypair,
    /// `0xc2` `ML-DSA-44` lattice keypair (`suite_family' = 1'`).
    pub mldsa44: DerivedKeypair,
    /// `0xc4` `SLH-DSA-SHA2-128s` hash-only keypair (`suite_family' = 2'`).
    pub slhdsa_sha2_128s: DerivedKeypair,
    /// Canonical 3-leaf Huffman Witness v2 `P2MR` tree (`0xc0` depth 1; `0xc2` & `0xc4` depth 2).
    pub tree: P2mrTree,
    /// BIP-350 Witness v2 `Bech32m` address (`bc1z...` / `tb1z...` / `bcrt1z...`).
    pub address: String,
}

impl fmt::Debug for AddressKeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<REDACTED>")
    }
}

/// Derives all three orthogonal v1 suite keypairs (`0xc0`, `0xc2`, `0xc4`), compiles the
/// Spec 01 §3.3 canonical 3-leaf `P2MR` Merkle tree, and encodes the Witness v2 `Bech32m` address.
///
/// Both `account_hardened` and `address_index_hardened` MUST have `HARDENED_BIT` (`>= 0x8000_0000`)
/// set; passing an unhardened index returns [`AgileWalletError::UnhardenedDerivationForbidden`].
pub fn derive_address_bundle(
    master: &MasterExtendedSeed,
    network: AgileNetwork,
    account_hardened: u32,
    role: KeyRole,
    address_index_hardened: u32,
) -> Result<AddressKeyBundle, AgileWalletError> {
    if (account_hardened & HARDENED_BIT) == 0 || (address_index_hardened & HARDENED_BIT) == 0 {
        return Err(AgileWalletError::UnhardenedDerivationForbidden);
    }

    let coin_h = network.coin_type_hardened();
    let role_h = role.hardened_index();

    let path_schnorr = AgileDerivationPath::from_hardened_components(
        PURPOSE_BITAGILE_HARDENED,
        coin_h,
        account_hardened,
        SuiteFamily::ClassicalSchnorr.hardened_index(),
        role_h,
        address_index_hardened,
    )?;
    let path_lattice = AgileDerivationPath::from_hardened_components(
        PURPOSE_BITAGILE_HARDENED,
        coin_h,
        account_hardened,
        SuiteFamily::StructuredLattice.hardened_index(),
        role_h,
        address_index_hardened,
    )?;
    let path_hash = AgileDerivationPath::from_hardened_components(
        PURPOSE_BITAGILE_HARDENED,
        coin_h,
        account_hardened,
        SuiteFamily::SymmetricHash.hardened_index(),
        role_h,
        address_index_hardened,
    )?;

    let entropy_schnorr = master.derive_leaf_entropy(&path_schnorr)?;
    let entropy_lattice = master.derive_leaf_entropy(&path_lattice)?;
    let entropy_hash = master.derive_leaf_entropy(&path_hash)?;

    let schnorr = SchnorrSecp256k1Suite.derive_keypair_from_entropy(&entropy_schnorr)?;
    let mldsa44 = MlDsa44Suite.derive_keypair_from_entropy(&entropy_lattice)?;
    let slhdsa_sha2_128s = SlhDsaSha2_128sSuite.derive_keypair_from_entropy(&entropy_hash)?;

    let tree = P2mrTreeBuilder::build_default_three_leaf(
        &schnorr.public_key,
        &mldsa44.public_key,
        &slhdsa_sha2_128s.public_key,
    )?;
    let address = tree.to_address(network)?;

    Ok(AddressKeyBundle {
        schnorr,
        mldsa44,
        slhdsa_sha2_128s,
        tree,
        address,
    })
}
