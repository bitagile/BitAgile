#![deny(clippy::unwrap_used, clippy::expect_used, clippy::float_arithmetic)]

//! Witness v2 `Pay-to-Merkle-Root (P2MR)` script tree, control block, and `Bech32m` codec.
//!
//! # Mainnet Pre-Activation Warning
//!
//! Witness v2 `P2MR` (`bc1z...`) outputs **MUST NOT** be created or funded on Bitcoin
//! mainnet before BIP-360 activates on mainnet (and, for BitAgile `0xc2`/`0xc4` leaves,
//! before the BitAgile soft fork activates). Use `regtest` or `signet` only (Spec 01 §1).

#[path = "profile.rs"]
pub mod profile;
pub use profile::P2mrProfile;

use std::collections::HashSet;

use agile_primitives::{
    tagged_hash_parts, AgileCryptoSuite, HardnessAssumption, MlDsa44Suite, SchnorrSecp256k1Suite,
    SlhDsaSha2_128sSuite, TAG_TAPBRANCH, TAG_TAPLEAF,
};
use bech32::{segwit, Fe32, Hrp};
use subtle::ConstantTimeEq;

use crate::error::AgileWalletError;
use crate::hd_derivation::AgileNetwork;

/// Witness v2 opcode (`OP_2`).
pub const OP_2: u8 = 0x52;
/// Push 1-byte data opcode (`OP_PUSHBYTES_1`).
pub const OP_PUSHBYTES_1: u8 = 0x01;
/// Push 32-byte data opcode (`OP_PUSHBYTES_32`).
pub const OP_PUSHBYTES_32: u8 = 0x20;
/// BIP-342 Schnorr verification opcode (`OP_CHECKSIG`).
pub const OP_CHECKSIG: u8 = 0xac;
/// BitAgile post-quantum verification opcode (`OP_CHECKAGILESIG`).
pub const OP_CHECKAGILESIG: u8 = 0xba;

/// Classical `secp256k1` BIP-342 leaf version (`0xc0`).
pub const LEAF_VERSION_CLASSICAL: u8 = 0xc0;
/// Structured-lattice post-quantum leaf version (`0xc2`).
pub const LEAF_VERSION_LATTICE: u8 = 0xc2;
/// Symmetric-hash post-quantum leaf version (`0xc4`).
pub const LEAF_VERSION_HASH: u8 = 0xc4;
/// Reserved (unassigned in v1 per ADR 0001) STARK leaf version (`0xc6`).
pub const LEAF_VERSION_RESERVED_STARK: u8 = 0xc6;

/// BIP-360 maximum Merkle depth (`m <= 128`).
pub const MAX_MERKLE_DEPTH: usize = 128;
/// Protocol DoS ceiling for a single witness stack element (`16 KiB`).
pub const MAX_WITNESS_ELEMENT_BYTES: usize = 16_384;
/// Bech32m field element representing SegWit Witness Version 2 (`'z'`).
pub const WITNESS_VERSION_V2: Fe32 = Fe32::Z;

/// Encodes a `usize` length using Bitcoin CompactSize varint format into a fixed stack buffer.
///
/// Returns `(buffer, active_len)` without heap allocation.
#[must_use]
pub fn encode_compact_size(len: usize) -> ([u8; 9], usize) {
    let val = len as u64;
    let mut buf = [0u8; 9];
    if val < 0xfd {
        buf[0] = val as u8;
        (buf, 1)
    } else if val <= 0xffff {
        buf[0] = 0xfd;
        let le = (val as u16).to_le_bytes();
        buf[1] = le[0];
        buf[2] = le[1];
        (buf, 3)
    } else if val <= 0xffff_ffff {
        buf[0] = 0xfe;
        let le = (val as u32).to_le_bytes();
        buf[1..5].copy_from_slice(&le);
        (buf, 5)
    } else {
        buf[0] = 0xff;
        let le = val.to_le_bytes();
        buf[1..9].copy_from_slice(&le);
        (buf, 9)
    }
}

/// Computes the BIP-360 leaf hash:
/// `TaggedHash("TapLeaf", (leaf_version & 0xfe) || compact_size(len(script)) || script)`.
#[must_use]
pub fn tapleaf_hash(leaf_version: u8, script: &[u8]) -> [u8; 32] {
    let ver = [leaf_version & 0xfe];
    let (cs_buf, cs_len) = encode_compact_size(script.len());
    let cs_slice = cs_buf.get(..cs_len).unwrap_or(&[]);
    tagged_hash_parts(TAG_TAPLEAF, &[&ver, cs_slice, script])
}

/// Computes the lexicographically sorted BIP-360 branch hash:
/// `TaggedHash("TapBranch", min(a, b) || max(a, b))`.
#[must_use]
pub fn tapbranch_hash(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (left, right) = if a <= b { (a, b) } else { (b, a) };
    tagged_hash_parts(TAG_TAPBRANCH, &[left, right])
}

/// A single validated script leaf inside a Witness v2 `P2MR` tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgileLeaf {
    /// Even leaf version (`0xc0`, `0xc2`, or `0xc4`).
    pub leaf_version: u8,
    /// Algorithm tag (`0x00` for `0xc0`, `0x03` for ML-DSA-44, `0x12` for SLH-DSA-SHA2-128s).
    pub alg_tag: u8,
    /// Cryptographic hardness assumption provided by this leaf.
    pub assumption: HardnessAssumption,
    /// Serialized leaf script (`34 B` for standard `0xc0` Schnorr, `36 B` for `0xc2`/`0xc4`,
    /// or arbitrary non-empty tapscript bytes under [`P2mrProfile::Bip360Plain`]).
    pub script: Vec<u8>,
    /// Precomputed BIP-360 `TapLeaf` hash.
    pub leaf_hash: [u8; 32],
    /// Estimated witness bytes (`pk + sig`) used for Huffman depth ordering and fee selection.
    pub estimated_witness_bytes: usize,
}

impl AgileLeaf {
    /// Constructs a 34-byte `0xc0` classical BIP-340 Schnorr leaf:
    /// `OP_PUSHBYTES_32 <32-byte xonly_pk> OP_CHECKSIG`.
    pub fn new_classical_schnorr(xonly_pk: &[u8]) -> Result<Self, AgileWalletError> {
        let suite = SchnorrSecp256k1Suite;
        // Validates canonical 32-byte secp256k1 x-only public key encoding.
        let _ = suite.pk_commitment(xonly_pk)?;

        let mut script = Vec::with_capacity(34);
        script.push(OP_PUSHBYTES_32);
        script.extend_from_slice(xonly_pk);
        script.push(OP_CHECKSIG);

        let leaf_hash = tapleaf_hash(LEAF_VERSION_CLASSICAL, &script);
        Ok(Self {
            leaf_version: LEAF_VERSION_CLASSICAL,
            alg_tag: SchnorrSecp256k1Suite::ALG_TAG,
            assumption: suite.assumption(),
            script,
            leaf_hash,
            estimated_witness_bytes: suite.estimated_witness_bytes(),
        })
    }

    /// Constructs a general BIP-342 `0xc0` tapscript leaf from arbitrary non-empty script bytes
    /// (for use with [`P2mrProfile::Bip360Plain`] or custom `0xc0` tapscript contracts).
    pub fn new_tapscript_0xc0(script: Vec<u8>) -> Result<Self, AgileWalletError> {
        if script.is_empty() {
            return Err(AgileWalletError::MalformedLeafScript(
                "BIP-360 tapscript leaf script must not be empty",
            ));
        }
        let leaf_hash = tapleaf_hash(LEAF_VERSION_CLASSICAL, &script);
        let estimated_witness_bytes = SchnorrSecp256k1Suite.estimated_witness_bytes();
        Ok(Self {
            leaf_version: LEAF_VERSION_CLASSICAL,
            alg_tag: SchnorrSecp256k1Suite::ALG_TAG,
            assumption: HardnessAssumption::EllipticCurveDlp,
            script,
            leaf_hash,
            estimated_witness_bytes,
        })
    }

    /// Constructs a fixed 36-byte `0xc2` or `0xc4` agile leaf (Spec 01 §2.1):
    /// `OP_PUSHBYTES_1 <alg_tag> OP_PUSHBYTES_32 <pk_commitment> OP_CHECKAGILESIG`.
    pub fn from_suite_public_key<S: AgileCryptoSuite>(
        suite: &S,
        raw_pk: &[u8],
    ) -> Result<Self, AgileWalletError> {
        let leaf_version = suite.suite_id();
        if leaf_version == LEAF_VERSION_CLASSICAL {
            return Self::new_classical_schnorr(raw_pk);
        }
        validate_supported_agile_leaf_version(leaf_version)?;

        let pk_commit = suite.pk_commitment(raw_pk)?;
        let alg_tag = suite.alg_tag();
        let mut script = Vec::with_capacity(36);
        script.push(OP_PUSHBYTES_1);
        script.push(alg_tag);
        script.push(OP_PUSHBYTES_32);
        script.extend_from_slice(&pk_commit);
        script.push(OP_CHECKAGILESIG);

        let leaf_hash = tapleaf_hash(leaf_version, &script);
        Ok(Self {
            leaf_version,
            alg_tag,
            assumption: suite.assumption(),
            script,
            leaf_hash,
            estimated_witness_bytes: suite.estimated_witness_bytes(),
        })
    }

    /// Constructs a 36-byte agile leaf directly from an already-computed 32-byte `pk_commitment`.
    pub fn from_pk_commitment(
        leaf_version: u8,
        alg_tag: u8,
        assumption: HardnessAssumption,
        pk_commitment: &[u8; 32],
        estimated_witness_bytes: usize,
    ) -> Result<Self, AgileWalletError> {
        validate_supported_agile_leaf_version(leaf_version)?;
        let mut script = Vec::with_capacity(36);
        script.push(OP_PUSHBYTES_1);
        script.push(alg_tag);
        script.push(OP_PUSHBYTES_32);
        script.extend_from_slice(pk_commitment);
        script.push(OP_CHECKAGILESIG);

        let leaf_hash = tapleaf_hash(leaf_version, &script);
        Ok(Self {
            leaf_version,
            alg_tag,
            assumption,
            script,
            leaf_hash,
            estimated_witness_bytes,
        })
    }
}

fn validate_supported_agile_leaf_version(leaf_version: u8) -> Result<(), AgileWalletError> {
    if (leaf_version & 0x01) != 0 || leaf_version == LEAF_VERSION_RESERVED_STARK {
        return Err(AgileWalletError::UnsupportedLeafVersion(leaf_version));
    }
    match leaf_version {
        LEAF_VERSION_LATTICE | LEAF_VERSION_HASH => Ok(()),
        _ => Err(AgileWalletError::UnsupportedLeafVersion(leaf_version)),
    }
}

fn validate_leaf_for_profile(
    profile: P2mrProfile,
    leaf_version: u8,
) -> Result<(), AgileWalletError> {
    if (leaf_version & 0x01) != 0 || leaf_version == LEAF_VERSION_RESERVED_STARK {
        return Err(AgileWalletError::UnsupportedLeafVersion(leaf_version));
    }
    match profile {
        P2mrProfile::BitAgile => match leaf_version {
            LEAF_VERSION_CLASSICAL | LEAF_VERSION_LATTICE | LEAF_VERSION_HASH => Ok(()),
            _ => Err(AgileWalletError::UnsupportedLeafVersion(leaf_version)),
        },
        P2mrProfile::Bip360Plain => {
            if leaf_version == LEAF_VERSION_CLASSICAL {
                Ok(())
            } else {
                Err(AgileWalletError::UnsupportedLeafVersion(leaf_version))
            }
        }
    }
}

/// Explicit binary script-tree topology node for exact BIP-360 tree layouts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum P2mrTreeNode {
    /// A single script leaf.
    Leaf(AgileLeaf),
    /// Binary internal branch combining left and right subtrees.
    Branch(Box<P2mrTreeNode>, Box<P2mrTreeNode>),
}

/// BIP-360 compact control block (`[leaf_version | 0x01] || sibling_hashes[0..m]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactControlBlock {
    /// Even leaf version (`c[0] & 0xfe`).
    pub leaf_version: u8,
    /// Merkle inclusion proof sibling hashes from leaf upward (`1 <= m <= 128`).
    pub merkle_path: Vec<[u8; 32]>,
}

impl CompactControlBlock {
    /// Creates a validated control block from an even `leaf_version` and non-empty `merkle_path`.
    pub fn new(leaf_version: u8, merkle_path: Vec<[u8; 32]>) -> Result<Self, AgileWalletError> {
        if (leaf_version & 0x01) != 0 || leaf_version == LEAF_VERSION_RESERVED_STARK {
            return Err(AgileWalletError::UnsupportedLeafVersion(leaf_version));
        }
        if merkle_path.is_empty() || merkle_path.len() > MAX_MERKLE_DEPTH {
            return Err(AgileWalletError::MalformedControlBlock(
                "control block Merkle depth m must satisfy 1 <= m <= 128",
            ));
        }
        Ok(Self {
            leaf_version,
            merkle_path,
        })
    }

    /// Merkle depth `m` (`1 <= m <= 128`).
    #[must_use]
    pub fn depth(&self) -> usize {
        self.merkle_path.len()
    }

    /// Serializes to `1 + 32 * m` bytes with the mandatory BIP-360 parity bit set (`leaf_version | 0x01`).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let byte_len = self.merkle_path.len().saturating_mul(32).saturating_add(1);
        let mut out = Vec::with_capacity(byte_len);
        out.push(self.leaf_version | 0x01);
        for sibling in &self.merkle_path {
            out.extend_from_slice(sibling);
        }
        out
    }

    /// Parses and validates a BIP-360 compact control block from wire bytes.
    ///
    /// Enforces:
    /// 1. `len == 1 + 32 * m` with `1 <= m <= 128` (depth-0 single-leaf trees are rejected by policy).
    /// 2. `c[0] & 0x01 == 0x01` (BIP-360 parity bit MUST be 1).
    /// 3. `leaf_version != 0xc6` (reserved in v1 per ADR 0001).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AgileWalletError> {
        let Some(&first) = bytes.first() else {
            return Err(AgileWalletError::MalformedControlBlock(
                "empty control block",
            ));
        };
        let Some(rem) = bytes.len().checked_sub(1) else {
            return Err(AgileWalletError::MalformedControlBlock(
                "empty control block",
            ));
        };
        if rem % 32 != 0 {
            return Err(AgileWalletError::MalformedControlBlock(
                "control block length must be 1 + 32*m bytes",
            ));
        }
        let m = rem / 32;
        if m == 0 || m > MAX_MERKLE_DEPTH {
            return Err(AgileWalletError::MalformedControlBlock(
                "control block depth m must satisfy 1 <= m <= 128",
            ));
        }
        if (first & 0x01) != 0x01 {
            return Err(AgileWalletError::MalformedControlBlock(
                "BIP-360 control block parity bit (c[0] & 1) must be 1",
            ));
        }
        let leaf_version = first & 0xfe;
        if leaf_version == LEAF_VERSION_RESERVED_STARK {
            return Err(AgileWalletError::UnsupportedLeafVersion(leaf_version));
        }

        let mut merkle_path = Vec::with_capacity(m);
        let tail = bytes
            .get(1..)
            .ok_or(AgileWalletError::MalformedControlBlock(
                "missing sibling hashes",
            ))?;
        for chunk in tail.chunks_exact(32) {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(chunk);
            merkle_path.push(hash);
        }

        Ok(Self {
            leaf_version,
            merkle_path,
        })
    }

    /// Reconstructs the 32-byte `P2MR` Merkle root for `leaf_script`.
    #[must_use]
    pub fn reconstruct_root(&self, leaf_script: &[u8]) -> [u8; 32] {
        let mut acc = tapleaf_hash(self.leaf_version, leaf_script);
        for sibling in &self.merkle_path {
            acc = tapbranch_hash(&acc, sibling);
        }
        acc
    }

    /// Verifies Merkle inclusion against `expected_merkle_root` in constant time.
    pub fn verify_inclusion(
        &self,
        leaf_script: &[u8],
        expected_merkle_root: &[u8; 32],
    ) -> Result<(), AgileWalletError> {
        let computed = self.reconstruct_root(leaf_script);
        if bool::from(computed.ct_eq(expected_merkle_root)) {
            Ok(())
        } else {
            Err(AgileWalletError::MerkleRootMismatch)
        }
    }
}

/// Compiled leaf entry with its Merkle inclusion control block inside a [`P2mrTree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledP2mrLeaf {
    pub leaf: AgileLeaf,
    pub control_block: CompactControlBlock,
}

/// Constructed Witness v2 `P2MR` Merkle tree validated against a [`P2mrProfile`].
///
/// # Mainnet Pre-Activation Warning
///
/// Do **not** fund mainnet `bc1z...` `P2MR` outputs before BIP-360 activates on mainnet
/// (Spec 01 §1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2mrTree {
    profile: P2mrProfile,
    merkle_root: [u8; 32],
    leaves: Vec<CompiledP2mrLeaf>,
}

impl P2mrTree {
    /// Returns the [`P2mrProfile`] under which this tree was validated.
    #[must_use]
    pub const fn profile(&self) -> P2mrProfile {
        self.profile
    }

    /// Returns the 32-byte Witness v2 `P2MR` Merkle root `M`.
    #[must_use]
    pub const fn merkle_root(&self) -> &[u8; 32] {
        &self.merkle_root
    }

    /// Returns all compiled leaves and their control blocks.
    #[must_use]
    pub fn leaves(&self) -> &[CompiledP2mrLeaf] {
        &self.leaves
    }

    /// Finds the first compiled leaf matching `(leaf_version, alg_tag)`.
    #[must_use]
    pub fn find_leaf(&self, leaf_version: u8, alg_tag: u8) -> Option<&CompiledP2mrLeaf> {
        self.leaves
            .iter()
            .find(|entry| entry.leaf.leaf_version == leaf_version && entry.leaf.alg_tag == alg_tag)
    }

    /// Returns the 34-byte Witness v2 `ScriptPubKey`: `0x52 0x20 <32-byte Merkle root M>`.
    ///
    /// **Warning:** Do not broadcast mainnet `P2MR` outputs before BIP-360 activates (Spec 01 §1).
    #[must_use]
    pub fn script_pubkey(&self) -> [u8; 34] {
        encode_p2mr_script_pubkey(&self.merkle_root)
    }

    /// Encodes the Witness v2 BIP-350 `Bech32m` address (`bc1z...`, `tb1z...`, `bcrt1z...`).
    ///
    /// **Warning:** Mainnet `bc1z...` addresses are anyone-can-spend until BIP-360 activates
    /// on mainnet; use `Signet` or `Regtest` only prior to activation (Spec 01 §1).
    pub fn to_address(&self, network: AgileNetwork) -> Result<String, AgileWalletError> {
        encode_p2mr_address(network, &self.merkle_root)
    }
}

/// Builder for Witness v2 `P2MR` trees parameterized by [`P2mrProfile`] (default [`P2mrProfile::BitAgile`]).
///
/// # Mainnet Pre-Activation Warning
///
/// Do **not** create or fund mainnet `P2MR` outputs under either profile before BIP-360
/// activates on mainnet (Spec 01 §1).
#[derive(Debug, Default, Clone)]
pub struct P2mrTreeBuilder {
    profile: P2mrProfile,
    leaves: Vec<AgileLeaf>,
}

#[derive(Clone)]
struct HuffmanNode {
    hash: [u8; 32],
    /// Maximum witness size in this subtree; larger witness = rarer spend = paired deeper first.
    max_witness_bytes: usize,
    /// Indices of leaves contained in this subtree.
    leaf_indices: Vec<usize>,
}

impl P2mrTreeBuilder {
    /// Creates an empty `P2MR` tree builder using the default [`P2mrProfile::BitAgile`] profile.
    #[must_use]
    pub fn new() -> Self {
        Self {
            profile: P2mrProfile::BitAgile,
            leaves: Vec::new(),
        }
    }

    /// Creates an empty `P2MR` tree builder with an explicit [`P2mrProfile`].
    ///
    /// - [`P2mrProfile::BitAgile`]: requires `>= 2` leaves (`m >= 1`) across `>= 2` orthogonal
    ///   [`HardnessAssumption`]s; permits `0xc0`, `0xc2`, `0xc4`.
    /// - [`P2mrProfile::Bip360Plain`]: permits **only** `0xc0` tapscript leaves, skips the
    ///   orthogonality requirement, and still requires `>= 2` leaves (`m >= 1`).
    ///
    /// **Warning:** Do not create mainnet `P2MR` outputs before BIP-360 activates (Spec 01 §1).
    #[must_use]
    pub const fn with_profile(profile: P2mrProfile) -> Self {
        Self {
            profile,
            leaves: Vec::new(),
        }
    }

    /// Returns the active [`P2mrProfile`] configured on this builder.
    #[must_use]
    pub const fn profile(&self) -> P2mrProfile {
        self.profile
    }

    /// Appends a validated [`AgileLeaf`] to the builder, enforcing the active [`P2mrProfile`]'s
    /// allowed leaf-version rules immediately.
    pub fn add_leaf(mut self, leaf: AgileLeaf) -> Result<Self, AgileWalletError> {
        validate_leaf_for_profile(self.profile, leaf.leaf_version)?;
        self.leaves.push(leaf);
        Ok(self)
    }

    /// Builds the canonical Spec 01 §3.3 three-leaf Huffman tree under [`P2mrProfile::BitAgile`]:
    /// - `0xc0` Schnorr at depth 1 (`33 B` control block)
    /// - `0xc2` lattice and `0xc4` hash-only paired under `B1` at depth 2 (`65 B` control block)
    pub fn build_default_three_leaf(
        schnorr_pk: &[u8],
        mldsa_pk: &[u8],
        slhdsa_pk: &[u8],
    ) -> Result<P2mrTree, AgileWalletError> {
        let l1 = AgileLeaf::new_classical_schnorr(schnorr_pk)?;
        let l2 = AgileLeaf::from_suite_public_key(&MlDsa44Suite, mldsa_pk)?;
        let l3 = AgileLeaf::from_suite_public_key(&SlhDsaSha2_128sSuite, slhdsa_pk)?;

        Self::new()
            .add_leaf(l1)?
            .add_leaf(l2)?
            .add_leaf(l3)?
            .build()
    }

    /// Compiles an explicit binary [`P2mrTreeNode`] topology under `profile`, preserving exact
    /// caller-specified branch structure and leaf declaration order while enforcing `1 <= m <= 128`,
    /// profile leaf-version rules, and (for [`P2mrProfile::BitAgile`]) `>= 2` orthogonal assumptions.
    pub fn build_explicit_tree(
        profile: P2mrProfile,
        root: P2mrTreeNode,
    ) -> Result<P2mrTree, AgileWalletError> {
        if matches!(root, P2mrTreeNode::Leaf(_)) {
            return match profile {
                P2mrProfile::BitAgile => Err(AgileWalletError::InsufficientOrthogonality),
                P2mrProfile::Bip360Plain => Err(AgileWalletError::MalformedControlBlock(
                    "depth-0 single-leaf P2MR trees are refused by wallet policy (m >= 1 required)",
                )),
            };
        }

        let (merkle_root, compiled) = compile_explicit_node(profile, &root, 0)?;

        if profile == P2mrProfile::BitAgile {
            let distinct_assumptions: HashSet<HardnessAssumption> =
                compiled.iter().map(|c| c.leaf.assumption).collect();
            if distinct_assumptions.len() < 2 {
                return Err(AgileWalletError::InsufficientOrthogonality);
            }
        }

        Ok(P2mrTree {
            profile,
            merkle_root,
            leaves: compiled,
        })
    }

    /// Compiles the added leaves into a Huffman-arranged [`P2mrTree`].
    ///
    /// Rejects trees with fewer than 2 leaves (preventing `m = 0` trees under both profiles)
    /// and, under [`P2mrProfile::BitAgile`], fewer than 2 distinct [`HardnessAssumption`] values.
    pub fn build(self) -> Result<P2mrTree, AgileWalletError> {
        if self.leaves.len() < 2 {
            return match self.profile {
                P2mrProfile::BitAgile => Err(AgileWalletError::InsufficientOrthogonality),
                P2mrProfile::Bip360Plain => Err(AgileWalletError::MalformedControlBlock(
                    "depth-0 single-leaf P2MR trees are refused by wallet policy (m >= 1 required)",
                )),
            };
        }

        for leaf in &self.leaves {
            validate_leaf_for_profile(self.profile, leaf.leaf_version)?;
        }

        if self.profile == P2mrProfile::BitAgile {
            let distinct_assumptions: HashSet<HardnessAssumption> =
                self.leaves.iter().map(|l| l.assumption).collect();
            if distinct_assumptions.len() < 2 {
                return Err(AgileWalletError::InsufficientOrthogonality);
            }
        }

        let n = self.leaves.len();
        let mut paths: Vec<Vec<[u8; 32]>> = vec![Vec::new(); n];
        let mut nodes: Vec<HuffmanNode> = self
            .leaves
            .iter()
            .enumerate()
            .map(|(idx, leaf)| HuffmanNode {
                hash: leaf.leaf_hash,
                max_witness_bytes: leaf.estimated_witness_bytes,
                leaf_indices: vec![idx],
            })
            .collect();

        // Deterministically pair the two heaviest (least frequently spent) subtrees first,
        // so the lightest leaf (e.g. 0xc0 Schnorr) stays at depth 1 while heavier fallback
        // leaves (0xc2, 0xc4) sit deeper.
        while nodes.len() > 1 {
            nodes.sort_by(|a, b| {
                b.max_witness_bytes
                    .cmp(&a.max_witness_bytes)
                    .then_with(|| b.hash.cmp(&a.hash))
            });

            // `nodes.len() >= 2` is guaranteed by the loop condition; remove index 1 before 0.
            let second = nodes.remove(1);
            let first = nodes.remove(0);

            for &idx in &first.leaf_indices {
                if let Some(p) = paths.get_mut(idx) {
                    p.push(second.hash);
                }
            }
            for &idx in &second.leaf_indices {
                if let Some(p) = paths.get_mut(idx) {
                    p.push(first.hash);
                }
            }

            let parent_hash = tapbranch_hash(&first.hash, &second.hash);
            let mut merged_indices = first.leaf_indices;
            merged_indices.extend(second.leaf_indices);
            let merged_weight = first.max_witness_bytes.min(second.max_witness_bytes);

            nodes.push(HuffmanNode {
                hash: parent_hash,
                max_witness_bytes: merged_weight,
                leaf_indices: merged_indices,
            });
        }

        let root_node = nodes
            .into_iter()
            .next()
            .ok_or(AgileWalletError::InsufficientOrthogonality)?;

        let mut compiled = Vec::with_capacity(n);
        for (leaf, path) in self.leaves.into_iter().zip(paths) {
            if path.len() > MAX_MERKLE_DEPTH {
                return Err(AgileWalletError::MerkleDepthExceeded);
            }
            let cb = CompactControlBlock::new(leaf.leaf_version, path)?;
            compiled.push(CompiledP2mrLeaf {
                leaf,
                control_block: cb,
            });
        }

        Ok(P2mrTree {
            profile: self.profile,
            merkle_root: root_node.hash,
            leaves: compiled,
        })
    }
}

fn compile_explicit_node(
    profile: P2mrProfile,
    node: &P2mrTreeNode,
    depth: usize,
) -> Result<([u8; 32], Vec<CompiledP2mrLeaf>), AgileWalletError> {
    if depth > MAX_MERKLE_DEPTH {
        return Err(AgileWalletError::MerkleDepthExceeded);
    }
    match node {
        P2mrTreeNode::Leaf(leaf) => {
            validate_leaf_for_profile(profile, leaf.leaf_version)?;
            // At leaf level (always depth >= 1 because root Leaf is rejected above),
            // initialize an empty sibling path; enclosing branches append siblings bottom-up.
            let placeholder = CompiledP2mrLeaf {
                leaf: leaf.clone(),
                control_block: CompactControlBlock {
                    leaf_version: leaf.leaf_version,
                    merkle_path: Vec::with_capacity(depth),
                },
            };
            Ok((leaf.leaf_hash, vec![placeholder]))
        }
        P2mrTreeNode::Branch(left, right) => {
            let next_depth = depth
                .checked_add(1)
                .ok_or(AgileWalletError::MerkleDepthExceeded)?;
            if next_depth > MAX_MERKLE_DEPTH {
                return Err(AgileWalletError::MerkleDepthExceeded);
            }
            let (left_hash, mut left_leaves) = compile_explicit_node(profile, left, next_depth)?;
            let (right_hash, mut right_leaves) = compile_explicit_node(profile, right, next_depth)?;

            for entry in &mut left_leaves {
                entry.control_block.merkle_path.push(right_hash);
            }
            for entry in &mut right_leaves {
                entry.control_block.merkle_path.push(left_hash);
            }

            left_leaves.extend(right_leaves);
            let branch_hash = tapbranch_hash(&left_hash, &right_hash);
            Ok((branch_hash, left_leaves))
        }
    }
}

/// Encodes a 32-byte `P2MR` Merkle root into a 34-byte Witness v2 `ScriptPubKey` (`0x52 0x20 <M>`).
///
/// **Warning:** Do not create or fund mainnet `P2MR` outputs before BIP-360 activates (Spec 01 §1).
#[must_use]
pub fn encode_p2mr_script_pubkey(merkle_root: &[u8; 32]) -> [u8; 34] {
    let mut spk = [0u8; 34];
    spk[0] = OP_2;
    spk[1] = OP_PUSHBYTES_32;
    spk[2..34].copy_from_slice(merkle_root);
    spk
}

/// Decodes a 34-byte Witness v2 `ScriptPubKey` (`0x52 0x20 <M>`) into its 32-byte Merkle root.
pub fn decode_p2mr_script_pubkey(spk: &[u8]) -> Result<[u8; 32], AgileWalletError> {
    if spk.len() != 34 {
        return Err(AgileWalletError::InvalidAddress(
            "Witness v2 P2MR scriptPubKey must be 34 bytes".to_string(),
        ));
    }
    let op_ver = spk.first().copied().unwrap_or_default();
    let push_len = spk.get(1).copied().unwrap_or_default();
    if op_ver != OP_2 || push_len != OP_PUSHBYTES_32 {
        return Err(AgileWalletError::InvalidAddress(
            "scriptPubKey does not match OP_2 OP_PUSHBYTES_32".to_string(),
        ));
    }
    let prog = spk.get(2..34).ok_or_else(|| {
        AgileWalletError::InvalidAddress("missing 32-byte P2MR Merkle root".to_string())
    })?;
    let mut root = [0u8; 32];
    root.copy_from_slice(prog);
    Ok(root)
}

/// Encodes a 32-byte `P2MR` Merkle root as a BIP-350 Witness v2 `Bech32m` address
/// (`bc1z...` on Mainnet, `tb1z...` on Testnet/Signet, `bcrt1z...` on Regtest).
///
/// **Warning:** Mainnet `bc1z...` outputs are anyone-can-spend until BIP-360 activates on
/// mainnet; use `Signet` or `Regtest` only prior to consensus activation (Spec 01 §1).
pub fn encode_p2mr_address(
    network: AgileNetwork,
    merkle_root: &[u8; 32],
) -> Result<String, AgileWalletError> {
    let hrp = Hrp::parse(network.bech32_hrp())
        .map_err(|e| AgileWalletError::InvalidAddress(format!("invalid HRP: {e}")))?;
    segwit::encode(hrp, WITNESS_VERSION_V2, merkle_root)
        .map_err(|e| AgileWalletError::InvalidAddress(format!("Bech32m encode failed: {e}")))
}

/// Decodes a BIP-350 Witness v2 `Bech32m` address and verifies its network HRP and 32-byte root.
pub fn decode_p2mr_address(
    address: &str,
    expected_network: AgileNetwork,
) -> Result<[u8; 32], AgileWalletError> {
    let (hrp, version, program) = segwit::decode(address)
        .map_err(|e| AgileWalletError::InvalidAddress(format!("Bech32m decode failed: {e}")))?;
    if hrp.as_str() != expected_network.bech32_hrp() {
        return Err(AgileWalletError::InvalidAddress(format!(
            "HRP mismatch: expected {}, got {}",
            expected_network.bech32_hrp(),
            hrp.as_str()
        )));
    }
    if version != WITNESS_VERSION_V2 {
        return Err(AgileWalletError::InvalidAddress(format!(
            "expected Witness v2 ('z'), got version {}",
            version.to_u8()
        )));
    }
    if program.len() != 32 {
        return Err(AgileWalletError::InvalidAddress(
            "Witness v2 P2MR program must be exactly 32 bytes".to_string(),
        ));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&program);
    Ok(root)
}

/// Verifies a full Witness v2 `P2MR` input witness stack against `expected_merkle_root` and `sighash`.
///
/// Enforces deterministic error precedence (`.trellis/spec/backend/error-handling.md`):
/// 1. Witness stack element count & byte ceilings (`<= 16 KiB` per element) + control-block format.
/// 2. Constant-time Merkle root inclusion (`subtle::ConstantTimeEq`).
/// 3. Leaf script template & constant-time `pk_commitment` check (for `0xc2`/`0xc4`).
/// 4. Integer-only cryptographic signature verification, returning consumed `VCU`.
pub fn verify_p2mr_spend(
    expected_merkle_root: &[u8; 32],
    sighash: &[u8; 32],
    witness_stack: &[&[u8]],
) -> Result<u32, AgileWalletError> {
    if witness_stack.len() < 3 || witness_stack.len() > 4 {
        return Err(AgileWalletError::MalformedWitness(
            "P2MR witness stack must contain 3 (0xc0) or 4 (0xc2/0xc4) elements",
        ));
    }
    for elem in witness_stack {
        if elem.len() > MAX_WITNESS_ELEMENT_BYTES {
            return Err(AgileWalletError::MalformedWitness(
                "witness element exceeds 16,384-byte DoS ceiling",
            ));
        }
    }

    let cb_idx = witness_stack.len().saturating_sub(1);
    let script_idx = witness_stack.len().saturating_sub(2);
    let cb_bytes = witness_stack
        .get(cb_idx)
        .copied()
        .ok_or(AgileWalletError::MalformedWitness("missing control block"))?;
    let leaf_script = witness_stack
        .get(script_idx)
        .copied()
        .ok_or(AgileWalletError::MalformedWitness("missing leaf script"))?;

    let control_block = CompactControlBlock::from_bytes(cb_bytes)?;
    control_block.verify_inclusion(leaf_script, expected_merkle_root)?;

    match control_block.leaf_version {
        LEAF_VERSION_CLASSICAL => {
            if witness_stack.len() != 3 {
                return Err(AgileWalletError::MalformedWitness(
                    "0xc0 Schnorr spend requires exactly 3 witness elements [sig, script, control_block]",
                ));
            }
            if leaf_script.len() != 34
                || leaf_script.first().copied() != Some(OP_PUSHBYTES_32)
                || leaf_script.get(33).copied() != Some(OP_CHECKSIG)
            {
                return Err(AgileWalletError::MalformedLeafScript(
                    "0xc0 leaf script must be 0x20 <32-byte xonly_pk> OP_CHECKSIG",
                ));
            }
            let xonly_pk = leaf_script
                .get(1..33)
                .ok_or(AgileWalletError::MalformedLeafScript(
                    "missing 32-byte x-only public key",
                ))?;
            let sig = witness_stack
                .first()
                .copied()
                .ok_or(AgileWalletError::MalformedWitness("missing signature"))?;

            let suite = SchnorrSecp256k1Suite;
            suite.verify(xonly_pk, sighash, sig)?;
            Ok(suite.vcu_cost())
        }
        LEAF_VERSION_LATTICE | LEAF_VERSION_HASH => {
            if witness_stack.len() != 4 {
                return Err(AgileWalletError::MalformedWitness(
                    "0xc2/0xc4 agile spend requires exactly 4 witness elements [sig, raw_pk, script, control_block]",
                ));
            }
            if leaf_script.len() != 36
                || leaf_script.first().copied() != Some(OP_PUSHBYTES_1)
                || leaf_script.get(2).copied() != Some(OP_PUSHBYTES_32)
                || leaf_script.get(35).copied() != Some(OP_CHECKAGILESIG)
            {
                return Err(AgileWalletError::MalformedLeafScript(
                    "agile leaf script must be 36-byte 0x01 <alg_tag> 0x20 <pk_commitment> OP_CHECKAGILESIG",
                ));
            }
            let alg_tag = leaf_script
                .get(1)
                .copied()
                .ok_or(AgileWalletError::MalformedLeafScript("missing alg_tag"))?;
            let expected_commit =
                leaf_script
                    .get(3..35)
                    .ok_or(AgileWalletError::MalformedLeafScript(
                        "missing 32-byte pk_commitment",
                    ))?;
            let sig = witness_stack
                .first()
                .copied()
                .ok_or(AgileWalletError::MalformedWitness("missing signature"))?;
            let raw_pk = witness_stack
                .get(1)
                .copied()
                .ok_or(AgileWalletError::MalformedWitness("missing raw_public_key"))?;

            match (control_block.leaf_version, alg_tag) {
                (LEAF_VERSION_LATTICE, MlDsa44Suite::ALG_TAG) => {
                    verify_agile_suite_spend(&MlDsa44Suite, expected_commit, raw_pk, sighash, sig)
                }
                (LEAF_VERSION_HASH, SlhDsaSha2_128sSuite::ALG_TAG) => verify_agile_suite_spend(
                    &SlhDsaSha2_128sSuite,
                    expected_commit,
                    raw_pk,
                    sighash,
                    sig,
                ),
                _ => Err(AgileWalletError::UnsupportedAlgTag {
                    leaf_version: control_block.leaf_version,
                    alg_tag,
                }),
            }
        }
        other => Err(AgileWalletError::UnsupportedLeafVersion(other)),
    }
}

fn verify_agile_suite_spend<S: AgileCryptoSuite>(
    suite: &S,
    expected_commit: &[u8],
    raw_pk: &[u8],
    sighash: &[u8; 32],
    sig: &[u8],
) -> Result<u32, AgileWalletError> {
    let computed_commit = suite.pk_commitment(raw_pk)?;
    if !bool::from(computed_commit.as_slice().ct_eq(expected_commit)) {
        return Err(AgileWalletError::PublicKeyCommitmentMismatch);
    }
    suite.verify(raw_pk, sighash, sig)?;
    Ok(suite.vcu_cost())
}
