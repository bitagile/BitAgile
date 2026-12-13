#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

//! `agile-p2mr-wallet`: `BIP-AgileHD` all-hardened multi-suite key derivation,
//! Witness v2 `Pay-to-Merkle-Root (P2MR)` tree builder & verifier, atomic WAL
//! counter anti-rollback store, and `S0/S1/S2` lifecycle failover router.

pub mod counter_store;
pub mod error;
pub mod failover_router;
pub mod hd_derivation;
pub mod p2mr_tree;

#[cfg(any(test, feature = "test-mock-stateful"))]
pub use counter_store::MockStatefulSigner;
pub use counter_store::{
    AtomicCounterStore, CounterLease, DeviceSlotConfig, StorageAuthKey, MAX_DEVICE_SLOT_ID,
};

pub use error::AgileWalletError;
#[cfg(any(test, feature = "test-mock-stateful"))]
pub use failover_router::StatefulOrFallbackOutcome;
pub use failover_router::{
    validate_spend_transaction_policy, verify_agile_transaction, AgileTxInput, FailoverSelector,
    OutputScriptKind, S1DrainRequirement, SelectedSpendLeaf, SpendPackage, SuiteHealthPolicy,
    TxOutputScript, TxVerificationReport, MAX_BLOCK_VCU, OP_RETURN,
};

pub use hd_derivation::{
    derive_address_bundle, harden_index, mnemonic_to_bip39_seed, AddressKeyBundle,
    AgileDerivationPath, AgileNetwork, DerivedHardenedNode, KeyRole, MasterExtendedSeed,
    SuiteFamily, HARDENED_BIT, PURPOSE_BITAGILE_HARDENED,
};
pub use p2mr_tree::{
    decode_p2mr_address, decode_p2mr_script_pubkey, encode_compact_size, encode_p2mr_address,
    encode_p2mr_script_pubkey, tapbranch_hash, tapleaf_hash, verify_p2mr_spend, AgileLeaf,
    CompactControlBlock, CompiledP2mrLeaf, P2mrTree, P2mrTreeBuilder, LEAF_VERSION_CLASSICAL,
    LEAF_VERSION_HASH, LEAF_VERSION_LATTICE, LEAF_VERSION_RESERVED_STARK, MAX_MERKLE_DEPTH,
    MAX_WITNESS_ELEMENT_BYTES, OP_2, OP_CHECKAGILESIG, OP_CHECKSIG, OP_PUSHBYTES_1,
    OP_PUSHBYTES_32, WITNESS_VERSION_V2,
};
