#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::float_arithmetic,
    unsafe_op_in_unsafe_fn
)]

//! `bitagile-ffi` (`libbitagile_verify.a`): panic-proof, integer-only C-FFI consensus
//! boundary bridging `agile-primitives` and `agile-p2mr-wallet` to Bitcoin Inquisition `29.x`.
//!
//! Enforces all six rules of Spec 04 §3.2:
//! 1. Every `#[no_mangle] pub extern "C"` function wraps its body in [`std::panic::catch_unwind`],
//!    returning [`BITAGILE_ERR_PANIC`] (`-1`) on any unexpected panic.
//! 2. All raw `(ptr, len)` arguments check non-null, alignment, and [`BITAGILE_FFI_MAX_SLICE_BYTES`]
//!    (`<= 65,536`) before constructing any Rust slice (zero untrusted preallocation).
//! 3. Merkle-root and public-key commitment checks use [`subtle::ConstantTimeEq`].
//! 4. 100% integer-only verification (`#![deny(clippy::float_arithmetic)]`) with platform-identical `VCU`.
//! 5. Zero second cryptographic implementation: delegates all hashing, Merkle inclusion,
//!    key commitments, signature checks, and `S1` drain classification to `agile-primitives`
//!    and `agile-p2mr-wallet`.
//! 6. Reproducible static archive `libbitagile_verify.a` locked by workspace `Cargo.lock`.

use std::panic::{catch_unwind, AssertUnwindSafe};

use agile_p2mr_wallet::{
    tapbranch_hash, tapleaf_hash, verify_agile_transaction, verify_p2mr_spend, AgileTxInput,
    AgileWalletError, CompactControlBlock, OutputScriptKind, SuiteHealthPolicy, TxOutputScript,
    LEAF_VERSION_CLASSICAL, LEAF_VERSION_HASH, LEAF_VERSION_LATTICE, LEAF_VERSION_RESERVED_STARK,
    MAX_BLOCK_VCU, MAX_MERKLE_DEPTH, MAX_WITNESS_ELEMENT_BYTES, OP_CHECKAGILESIG, OP_CHECKSIG,
    OP_PUSHBYTES_1, OP_PUSHBYTES_32,
};
use agile_primitives::{
    AgileCryptoSuite, MlDsa44Suite, SchnorrSecp256k1Suite, SlhDsaSha2_128sSuite,
    SuiteLifecycleState,
};
use subtle::ConstantTimeEq;

/// C ABI version returned by [`bitagile_abi_version`].
pub const BITAGILE_ABI_VERSION: u32 = 1;

/// Hard per-slice byte ceiling enforced before `std::slice::from_raw_parts` (Spec 04 §3.2 rule 2).
pub const BITAGILE_FFI_MAX_SLICE_BYTES: usize = 65_536;

/// Maximum witness stack items accepted across the FFI boundary for a single P2MR input.
pub const BITAGILE_FFI_MAX_WITNESS_ITEMS: usize = 16;

/// Maximum inputs or outputs accepted per transaction call across the FFI boundary.
pub const BITAGILE_FFI_MAX_TX_IO_ITEMS: usize = 4_096;

/// Verification succeeded (`0`).
pub const BITAGILE_OK: i32 = 0;
/// Caught internal Rust panic (`-1`, Spec 04 §3.2 rule 1).
pub const BITAGILE_ERR_PANIC: i32 = -1;
/// Null pointer, misaligned struct pointer, or length exceeding FFI / witness ceilings (`-2`).
pub const BITAGILE_ERR_NULL_OR_BOUNDS: i32 = -2;
/// Malformed BIP-360 control block (`c[0] & 1 != 1`, bad length, `m > 128`, or forbidden `m == 0`) (`-3`).
pub const BITAGILE_ERR_MALFORMED_CONTROL_BLOCK: i32 = -3;
/// Constant-time Witness v2 P2MR Merkle root mismatch (`-4`).
pub const BITAGILE_ERR_MERKLE_ROOT_MISMATCH: i32 = -4;
/// Unsupported or reserved leaf version / `(leaf_version, alg_tag)` combination (`-5`).
pub const BITAGILE_ERR_UNSUPPORTED_SUITE: i32 = -5;
/// Suite disabled by `S2` circuit breaker (`SuiteDisabled`) (`-6`).
pub const BITAGILE_ERR_SUITE_DISABLED: i32 = -6;
/// `S1` Drain-Only Output Rule violated (`InvalidS1DrainOutput`) (`-7`).
pub const BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT: i32 = -7;
/// Constant-time 32-byte `pk_commitment` mismatch (`-8`).
pub const BITAGILE_ERR_PK_COMMITMENT_MISMATCH: i32 = -8;
/// Cryptographic signature verification failed or non-canonical signature encoding (`-9`).
pub const BITAGILE_ERR_SIG_VERIFICATION_FAILED: i32 = -9;
/// Transaction or block Verification Cost Units exceeded ceiling (`<= 80,000 VCU`) (`-10`).
pub const BITAGILE_ERR_VCU_BUDGET_EXCEEDED: i32 = -10;
/// Malformed leaf script template or wrong witness element count (`-11`).
pub const BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS: i32 = -11;

/// Standalone Spec 01 v0.3.0 leaf profile: `(0xc0 classical, 0xc2 lattice, 0xc4 hash)`.
pub const BITAGILE_LEAF_PROFILE_DEFAULT: u8 = 0;
/// Collision-free co-deployment profile alongside BIP-440/441 (`0xc2` Tapleaf): `(0xc0, 0xc8, 0xca)`.
pub const BITAGILE_LEAF_PROFILE_BIP441_COMPAT: u8 = 1;

/// Lattice leaf version under [`BITAGILE_LEAF_PROFILE_BIP441_COMPAT`] (`0xc8`).
pub const BITAGILE_LEAF_LATTICE_BIP441_COMPAT: u8 = 0xc8;
/// Symmetric-hash leaf version under [`BITAGILE_LEAF_PROFILE_BIP441_COMPAT`] (`0xca`).
pub const BITAGILE_LEAF_HASH_BIP441_COMPAT: u8 = 0xca;

/// `SuiteLifecycleState::ActiveS0` wire encoding (`0`).
pub const BITAGILE_STATE_ACTIVE_S0: u8 = 0;
/// `SuiteLifecycleState::IsolatedS1` wire encoding (`1`).
pub const BITAGILE_STATE_ISOLATED_S1: u8 = 1;
/// `SuiteLifecycleState::DisabledS2` wire encoding (`2`).
pub const BITAGILE_STATE_DISABLED_S2: u8 = 2;

/// Read-only byte slice descriptor passed across the C ABI.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BitAgileByteSlice {
    pub ptr: *const u8,
    pub len: usize,
}

/// Deployment-controlled suite lifecycle states, leaf profile, and VCU ceiling.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitAgilePolicyConfig {
    pub leaf_profile: u8,
    pub state_classical: u8,
    pub state_lattice: u8,
    pub state_hash: u8,
    pub s1_vcu_surcharge: u32,
    pub max_vcu_budget: u32,
}

impl Default for BitAgilePolicyConfig {
    fn default() -> Self {
        Self {
            leaf_profile: BITAGILE_LEAF_PROFILE_DEFAULT,
            state_classical: BITAGILE_STATE_ACTIVE_S0,
            state_lattice: BITAGILE_STATE_ACTIVE_S0,
            state_hash: BITAGILE_STATE_ACTIVE_S0,
            s1_vcu_surcharge: 0,
            max_vcu_budget: MAX_BLOCK_VCU,
        }
    }
}

/// Single Witness v2 `P2MR` input passed to [`bitagile_verify_transaction`].
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BitAgileTxInputFfi {
    pub expected_merkle_root_32: *const u8,
    pub sighash_32: *const u8,
    pub witness_items: *const BitAgileByteSlice,
    pub witness_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResolvedPolicy {
    leaf_profile: u8,
    lattice_leaf_version: u8,
    hash_leaf_version: u8,
    classical_state: SuiteLifecycleState,
    lattice_state: SuiteLifecycleState,
    hash_state: SuiteLifecycleState,
    s1_vcu_surcharge: u32,
    effective_max_vcu: u32,
}

impl ResolvedPolicy {
    fn from_raw(cfg: &BitAgilePolicyConfig) -> Result<Self, i32> {
        let (lattice_leaf_version, hash_leaf_version) = match cfg.leaf_profile {
            BITAGILE_LEAF_PROFILE_DEFAULT => (LEAF_VERSION_LATTICE, LEAF_VERSION_HASH),
            BITAGILE_LEAF_PROFILE_BIP441_COMPAT => (
                BITAGILE_LEAF_LATTICE_BIP441_COMPAT,
                BITAGILE_LEAF_HASH_BIP441_COMPAT,
            ),
            _ => return Err(BITAGILE_ERR_NULL_OR_BOUNDS),
        };
        let classical_state = decode_lifecycle_state(cfg.state_classical)?;
        let lattice_state = decode_lifecycle_state(cfg.state_lattice)?;
        let hash_state = decode_lifecycle_state(cfg.state_hash)?;

        let effective_max_vcu = if cfg.max_vcu_budget == 0 {
            MAX_BLOCK_VCU
        } else if cfg.max_vcu_budget <= MAX_BLOCK_VCU {
            cfg.max_vcu_budget
        } else {
            return Err(BITAGILE_ERR_NULL_OR_BOUNDS);
        };

        Ok(Self {
            leaf_profile: cfg.leaf_profile,
            lattice_leaf_version,
            hash_leaf_version,
            classical_state,
            lattice_state,
            hash_state,
            s1_vcu_surcharge: cfg.s1_vcu_surcharge,
            effective_max_vcu,
        })
    }

    fn state_for_leaf(&self, leaf_version: u8) -> Result<SuiteLifecycleState, i32> {
        if leaf_version == LEAF_VERSION_CLASSICAL {
            Ok(self.classical_state)
        } else if leaf_version == self.lattice_leaf_version {
            Ok(self.lattice_state)
        } else if leaf_version == self.hash_leaf_version {
            Ok(self.hash_state)
        } else {
            Err(BITAGILE_ERR_UNSUPPORTED_SUITE)
        }
    }

    fn to_wallet_health_policy(self) -> SuiteHealthPolicy {
        let mut hp = SuiteHealthPolicy::all_active_s0();
        hp.set_state(LEAF_VERSION_CLASSICAL, self.classical_state);
        hp.set_state(LEAF_VERSION_LATTICE, self.lattice_state);
        hp.set_state(LEAF_VERSION_HASH, self.hash_state);
        hp
    }
}

const fn decode_lifecycle_state(code: u8) -> Result<SuiteLifecycleState, i32> {
    match code {
        BITAGILE_STATE_ACTIVE_S0 => Ok(SuiteLifecycleState::ActiveS0),
        BITAGILE_STATE_ISOLATED_S1 => Ok(SuiteLifecycleState::IsolatedS1),
        BITAGILE_STATE_DISABLED_S2 => Ok(SuiteLifecycleState::DisabledS2),
        _ => Err(BITAGILE_ERR_NULL_OR_BOUNDS),
    }
}

const fn map_wallet_error(err: &AgileWalletError) -> i32 {
    match err {
        AgileWalletError::MalformedControlBlock(_) | AgileWalletError::MerkleDepthExceeded => {
            BITAGILE_ERR_MALFORMED_CONTROL_BLOCK
        }
        AgileWalletError::MerkleRootMismatch => BITAGILE_ERR_MERKLE_ROOT_MISMATCH,
        AgileWalletError::UnsupportedLeafVersion(_)
        | AgileWalletError::UnsupportedAlgTag { .. }
        | AgileWalletError::ReservedSuiteFamily(_) => BITAGILE_ERR_UNSUPPORTED_SUITE,
        AgileWalletError::SuiteDisabled(_) => BITAGILE_ERR_SUITE_DISABLED,
        AgileWalletError::InvalidS1DrainOutput => BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT,
        AgileWalletError::PublicKeyCommitmentMismatch => BITAGILE_ERR_PK_COMMITMENT_MISMATCH,
        AgileWalletError::VcuBudgetExceeded { .. } => BITAGILE_ERR_VCU_BUDGET_EXCEEDED,
        AgileWalletError::MalformedLeafScript(_) | AgileWalletError::MalformedWitness(_) => {
            BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS
        }
        AgileWalletError::Primitive(_) => BITAGILE_ERR_SIG_VERIFICATION_FAILED,
        AgileWalletError::UnhardenedDerivationForbidden
        | AgileWalletError::IndexOutOfRange(_)
        | AgileWalletError::InvalidKeyMaterial(_)
        | AgileWalletError::InvalidDerivationPath(_)
        | AgileWalletError::InsufficientOrthogonality
        | AgileWalletError::InvalidAddress(_)
        | AgileWalletError::CounterRollbackDetected
        | AgileWalletError::CounterPersistenceFailure(_)
        | AgileWalletError::NoViableSpendLeaf => BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS,
    }
}

const fn is_defined_bip342_sighash_byte(hash_type: u8) -> bool {
    matches!(hash_type, 0x01 | 0x02 | 0x03 | 0x81 | 0x82 | 0x83)
}

fn read_byte_slice<'a>(ptr: *const u8, len: usize, max_len: usize) -> Result<&'a [u8], i32> {
    if ptr.is_null() || len > max_len || len > BITAGILE_FFI_MAX_SLICE_BYTES {
        return Err(BITAGILE_ERR_NULL_OR_BOUNDS);
    }
    if len == 0 {
        return Ok(&[]);
    }
    // SAFETY: `ptr` is non-null, `u8` has alignment 1, and `0 < len <= max_len <= 65,536`.
    // The C caller guarantees `ptr` points to `len` initialized readable bytes for the call duration.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Ok(slice)
}

fn read_fixed_32(ptr: *const u8) -> Result<[u8; 32], i32> {
    let slice = read_byte_slice(ptr, 32, 32)?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(slice);
    Ok(arr)
}

fn read_struct_ref<'a, T>(ptr: *const T) -> Result<&'a T, i32> {
    if ptr.is_null() || !ptr.is_aligned() {
        return Err(BITAGILE_ERR_NULL_OR_BOUNDS);
    }
    // SAFETY: `ptr` is non-null and aligned for `T`; caller guarantees valid initialized `T`.
    Ok(unsafe { &*ptr })
}

fn read_struct_slice<'a, T>(ptr: *const T, len: usize, max_items: usize) -> Result<&'a [T], i32> {
    if ptr.is_null() || !ptr.is_aligned() || len > max_items {
        return Err(BITAGILE_ERR_NULL_OR_BOUNDS);
    }
    if len == 0 {
        return Ok(&[]);
    }
    // SAFETY: `ptr` is non-null, properly aligned for `T`, and `0 < len <= max_items`.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

fn write_out_u8(ptr: *mut u8, val: u8) -> Result<(), i32> {
    if ptr.is_null() {
        return Err(BITAGILE_ERR_NULL_OR_BOUNDS);
    }
    // SAFETY: `ptr` is non-null and `u8` has alignment 1.
    unsafe {
        *ptr = val;
    }
    Ok(())
}

fn write_out_u32(ptr: *mut u32, val: u32) -> Result<(), i32> {
    if ptr.is_null() || !ptr.is_aligned() {
        return Err(BITAGILE_ERR_NULL_OR_BOUNDS);
    }
    // SAFETY: `ptr` is non-null and properly aligned for `u32`.
    unsafe {
        *ptr = val;
    }
    Ok(())
}

fn write_out_32(ptr: *mut u8, val: &[u8; 32]) -> Result<(), i32> {
    if ptr.is_null() {
        return Err(BITAGILE_ERR_NULL_OR_BOUNDS);
    }
    // SAFETY: `ptr` is non-null, `u8` has alignment 1, and caller provides a 32-byte output buffer.
    let out_slice = unsafe { std::slice::from_raw_parts_mut(ptr, 32) };
    out_slice.copy_from_slice(val);
    Ok(())
}

#[inline]
fn guard_ffi<F>(f: F) -> i32
where
    F: FnOnce() -> Result<i32, i32>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(code)) => code,
        Ok(Err(err_code)) => err_code,
        Err(_) => BITAGILE_ERR_PANIC,
    }
}

/// Returns [`BITAGILE_ABI_VERSION`] (`1`), or `0` if a panic was caught.
#[no_mangle]
pub extern "C" fn bitagile_abi_version() -> u32 {
    catch_unwind(|| BITAGILE_ABI_VERSION).unwrap_or(0)
}

/// Computes BIP-360 `TapLeaf` hash by delegating directly to [`agile_p2mr_wallet::tapleaf_hash`].
#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn bitagile_compute_tapleaf_hash(
    leaf_version: u8,
    script_ptr: *const u8,
    script_len: usize,
    out_hash_32: *mut u8,
) -> i32 {
    guard_ffi(|| {
        if out_hash_32.is_null() {
            return Err(BITAGILE_ERR_NULL_OR_BOUNDS);
        }
        let script = read_byte_slice(script_ptr, script_len, BITAGILE_FFI_MAX_SLICE_BYTES)?;
        let digest = tapleaf_hash(leaf_version, script);
        write_out_32(out_hash_32, &digest)?;
        Ok(BITAGILE_OK)
    })
}

/// Computes lexicographically sorted BIP-360 `TapBranch` hash via [`agile_p2mr_wallet::tapbranch_hash`].
#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn bitagile_compute_tapbranch_hash(
    left_32: *const u8,
    right_32: *const u8,
    out_hash_32: *mut u8,
) -> i32 {
    guard_ffi(|| {
        if out_hash_32.is_null() {
            return Err(BITAGILE_ERR_NULL_OR_BOUNDS);
        }
        let left = read_fixed_32(left_32)?;
        let right = read_fixed_32(right_32)?;
        let digest = tapbranch_hash(&left, &right);
        write_out_32(out_hash_32, &digest)?;
        Ok(BITAGILE_OK)
    })
}

fn verify_p2mr_root_inner(
    control: &[u8],
    script: &[u8],
    expected_program: &[u8; 32],
    allow_depth_zero: bool,
) -> Result<u8, i32> {
    let Some(&first) = control.first() else {
        return Err(BITAGILE_ERR_MALFORMED_CONTROL_BLOCK);
    };
    let rem = control.len().saturating_sub(1);
    if !rem.is_multiple_of(32) {
        return Err(BITAGILE_ERR_MALFORMED_CONTROL_BLOCK);
    }
    let m = rem / 32;
    if m > MAX_MERKLE_DEPTH || (m == 0 && !allow_depth_zero) {
        return Err(BITAGILE_ERR_MALFORMED_CONTROL_BLOCK);
    }
    if (first & 0x01) != 0x01 {
        return Err(BITAGILE_ERR_MALFORMED_CONTROL_BLOCK);
    }
    let leaf_version = first & 0xfe;
    if leaf_version == LEAF_VERSION_RESERVED_STARK {
        return Err(BITAGILE_ERR_UNSUPPORTED_SUITE);
    }

    if m == 0 {
        let leaf_digest = tapleaf_hash(leaf_version, script);
        if bool::from(leaf_digest.ct_eq(expected_program)) {
            Ok(leaf_version)
        } else {
            Err(BITAGILE_ERR_MERKLE_ROOT_MISMATCH)
        }
    } else {
        let cb = CompactControlBlock::from_bytes(control).map_err(|e| map_wallet_error(&e))?;
        cb.verify_inclusion(script, expected_program)
            .map_err(|e| map_wallet_error(&e))?;
        Ok(cb.leaf_version)
    }
}

/// Validates a BIP-360 Witness v2 `P2MR` control block and checks constant-time Merkle root equality.
#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn bitagile_verify_p2mr_root(
    control_ptr: *const u8,
    control_len: usize,
    script_ptr: *const u8,
    script_len: usize,
    program_32_ptr: *const u8,
    allow_depth_zero: u8,
    out_leaf_version: *mut u8,
) -> i32 {
    guard_ffi(|| {
        if out_leaf_version.is_null() {
            return Err(BITAGILE_ERR_NULL_OR_BOUNDS);
        }
        // Control block max valid size is 1 + 32 * 128 = 4,097 bytes; read up to 65,536 so
        // oversized control blocks (> 4,097 and <= 65,536) deterministically return MALFORMED_CONTROL_BLOCK.
        let control = read_byte_slice(control_ptr, control_len, BITAGILE_FFI_MAX_SLICE_BYTES)?;
        let script = read_byte_slice(script_ptr, script_len, BITAGILE_FFI_MAX_SLICE_BYTES)?;
        let expected_program = read_fixed_32(program_32_ptr)?;
        let leaf_ver =
            verify_p2mr_root_inner(control, script, &expected_program, allow_depth_zero != 0)?;
        write_out_u8(out_leaf_version, leaf_ver)?;
        Ok(BITAGILE_OK)
    })
}

fn verify_schnorr_core(
    xonly_pk: &[u8; 32],
    sighash: &[u8; 32],
    sig: &[u8],
    resolved: &ResolvedPolicy,
) -> Result<(u32, bool), i32> {
    match resolved.classical_state {
        SuiteLifecycleState::DisabledS2 => return Err(BITAGILE_ERR_SUITE_DISABLED),
        SuiteLifecycleState::IsolatedS1 | SuiteLifecycleState::ActiveS0 => {}
    }

    let raw_sig_64 = match sig.len() {
        64 => sig,
        65 => {
            let hash_type = sig
                .get(64)
                .copied()
                .ok_or(BITAGILE_ERR_SIG_VERIFICATION_FAILED)?;
            if !is_defined_bip342_sighash_byte(hash_type) {
                return Err(BITAGILE_ERR_SIG_VERIFICATION_FAILED);
            }
            sig.get(..64).ok_or(BITAGILE_ERR_SIG_VERIFICATION_FAILED)?
        }
        _ => return Err(BITAGILE_ERR_SIG_VERIFICATION_FAILED),
    };

    let suite = SchnorrSecp256k1Suite;
    suite
        .verify(xonly_pk, sighash, raw_sig_64)
        .map_err(|_| BITAGILE_ERR_SIG_VERIFICATION_FAILED)?;

    let is_s1 = resolved.classical_state == SuiteLifecycleState::IsolatedS1;
    let base_vcu = suite.vcu_cost();
    let vcu = if is_s1 {
        base_vcu
            .checked_add(resolved.s1_vcu_surcharge)
            .ok_or(BITAGILE_ERR_VCU_BUDGET_EXCEEDED)?
    } else {
        base_vcu
    };
    if vcu > resolved.effective_max_vcu {
        return Err(BITAGILE_ERR_VCU_BUDGET_EXCEEDED);
    }
    Ok((vcu, is_s1))
}

/// Verifies a BIP-340/342 64B or 65B Schnorr signature via [`SchnorrSecp256k1Suite`] with `S0/S1/S2` gating.
#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn bitagile_verify_schnorr_tapscript(
    xonly_pk_32: *const u8,
    sighash_32: *const u8,
    sig_ptr: *const u8,
    sig_len: usize,
    policy: *const BitAgilePolicyConfig,
    out_vcu: *mut u32,
    out_is_s1: *mut u8,
) -> i32 {
    guard_ffi(|| {
        if out_vcu.is_null() || !out_vcu.is_aligned() || out_is_s1.is_null() {
            return Err(BITAGILE_ERR_NULL_OR_BOUNDS);
        }
        let xonly_pk = read_fixed_32(xonly_pk_32)?;
        let sighash = read_fixed_32(sighash_32)?;
        let sig = read_byte_slice(sig_ptr, sig_len, MAX_WITNESS_ELEMENT_BYTES)?;
        let raw_policy = read_struct_ref(policy)?;
        let resolved = ResolvedPolicy::from_raw(raw_policy)?;

        let (vcu, is_s1) = verify_schnorr_core(&xonly_pk, &sighash, sig, &resolved)?;
        write_out_u32(out_vcu, vcu)?;
        write_out_u8(out_is_s1, u8::from(is_s1))?;
        Ok(BITAGILE_OK)
    })
}

fn verify_agile_suite_core<S: AgileCryptoSuite>(
    suite: &S,
    state: SuiteLifecycleState,
    expected_commit_32: &[u8],
    raw_pk: &[u8],
    sighash: &[u8; 32],
    sig: &[u8],
    resolved: &ResolvedPolicy,
) -> Result<(u32, bool), i32> {
    if state == SuiteLifecycleState::DisabledS2 {
        return Err(BITAGILE_ERR_SUITE_DISABLED);
    }
    if expected_commit_32.len() != 32 {
        return Err(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS);
    }

    let is_s1 = state == SuiteLifecycleState::IsolatedS1;
    let vcu = if is_s1 {
        suite
            .vcu_cost()
            .checked_add(resolved.s1_vcu_surcharge)
            .ok_or(BITAGILE_ERR_VCU_BUDGET_EXCEEDED)?
    } else {
        suite.vcu_cost()
    };
    if vcu > resolved.effective_max_vcu {
        return Err(BITAGILE_ERR_VCU_BUDGET_EXCEEDED);
    }

    let computed_commit = suite
        .pk_commitment(raw_pk)
        .map_err(|_| BITAGILE_ERR_SIG_VERIFICATION_FAILED)?;
    if !bool::from(computed_commit.as_slice().ct_eq(expected_commit_32)) {
        return Err(BITAGILE_ERR_PK_COMMITMENT_MISMATCH);
    }
    suite
        .verify(raw_pk, sighash, sig)
        .map_err(|_| BITAGILE_ERR_SIG_VERIFICATION_FAILED)?;
    Ok((vcu, is_s1))
}

fn dispatch_op_checkagilesig(
    leaf_version: u8,
    alg_tag: u8,
    pk_commit: &[u8],
    raw_pk: &[u8],
    sighash: &[u8; 32],
    sig: &[u8],
    resolved: &ResolvedPolicy,
) -> Result<(u32, bool), i32> {
    if leaf_version == LEAF_VERSION_RESERVED_STARK || (leaf_version & 0x01) != 0 {
        return Err(BITAGILE_ERR_UNSUPPORTED_SUITE);
    }
    if leaf_version == resolved.lattice_leaf_version && alg_tag == MlDsa44Suite::ALG_TAG {
        verify_agile_suite_core(
            &MlDsa44Suite,
            resolved.lattice_state,
            pk_commit,
            raw_pk,
            sighash,
            sig,
            resolved,
        )
    } else if leaf_version == resolved.hash_leaf_version && alg_tag == SlhDsaSha2_128sSuite::ALG_TAG
    {
        verify_agile_suite_core(
            &SlhDsaSha2_128sSuite,
            resolved.hash_state,
            pk_commit,
            raw_pk,
            sighash,
            sig,
            resolved,
        )
    } else {
        Err(BITAGILE_ERR_UNSUPPORTED_SUITE)
    }
}

/// Evaluates `OP_CHECKAGILESIG` (`0xba`) inside a BitAgile P2MR leaf (`(0xc2, 0xc4)` or `(0xc8, 0xca)`).
#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn bitagile_verify_op_checkagilesig(
    leaf_version: u8,
    alg_tag: u8,
    pk_commit_ptr: *const u8,
    pk_commit_len: usize,
    raw_pk_ptr: *const u8,
    raw_pk_len: usize,
    sighash_32: *const u8,
    sig_ptr: *const u8,
    sig_len: usize,
    policy: *const BitAgilePolicyConfig,
    out_vcu: *mut u32,
    out_is_s1: *mut u8,
) -> i32 {
    guard_ffi(|| {
        if out_vcu.is_null() || !out_vcu.is_aligned() || out_is_s1.is_null() {
            return Err(BITAGILE_ERR_NULL_OR_BOUNDS);
        }
        let pk_commit = read_byte_slice(pk_commit_ptr, pk_commit_len, MAX_WITNESS_ELEMENT_BYTES)?;
        let raw_pk = read_byte_slice(raw_pk_ptr, raw_pk_len, MAX_WITNESS_ELEMENT_BYTES)?;
        let sighash = read_fixed_32(sighash_32)?;
        let sig = read_byte_slice(sig_ptr, sig_len, MAX_WITNESS_ELEMENT_BYTES)?;
        let raw_policy = read_struct_ref(policy)?;
        let resolved = ResolvedPolicy::from_raw(raw_policy)?;

        let (vcu, is_s1) = dispatch_op_checkagilesig(
            leaf_version,
            alg_tag,
            pk_commit,
            raw_pk,
            &sighash,
            sig,
            &resolved,
        )?;
        write_out_u32(out_vcu, vcu)?;
        write_out_u8(out_is_s1, u8::from(is_s1))?;
        Ok(BITAGILE_OK)
    })
}

fn check_s1_drain_outputs_inner(outputs: &[TxOutputScript]) -> Result<(), i32> {
    if outputs.is_empty() {
        return Err(BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT);
    }
    let mut has_p2mr_destination = false;
    for out in outputs {
        match out.classify() {
            OutputScriptKind::OpReturn => {}
            OutputScriptKind::WitnessV2P2mr(_) => {
                has_p2mr_destination = true;
            }
            OutputScriptKind::LegacyOrUnupgraded => {
                return Err(BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT);
            }
        }
    }
    if !has_p2mr_destination {
        return Err(BITAGILE_ERR_INVALID_S1_DRAIN_OUTPUT);
    }
    Ok(())
}

/// Validates the transaction-level `S1` Drain-Only Output Rule across all serialized `scriptPubKey`s.
#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn bitagile_check_s1_drain_outputs(
    outputs_ptr: *const BitAgileByteSlice,
    outputs_len: usize,
) -> i32 {
    guard_ffi(|| {
        let raw_outputs =
            read_struct_slice(outputs_ptr, outputs_len, BITAGILE_FFI_MAX_TX_IO_ITEMS)?;
        let mut parsed_outputs = Vec::with_capacity(raw_outputs.len());
        for item in raw_outputs {
            let bytes = read_byte_slice(item.ptr, item.len, BITAGILE_FFI_MAX_SLICE_BYTES)?;
            parsed_outputs.push(TxOutputScript::from_raw(bytes.to_vec()));
        }
        check_s1_drain_outputs_inner(&parsed_outputs)?;
        Ok(BITAGILE_OK)
    })
}

fn verify_single_witness_inner(
    merkle_root: &[u8; 32],
    sighash: &[u8; 32],
    witness_slices: &[&[u8]],
    resolved: &ResolvedPolicy,
) -> Result<(u32, bool), i32> {
    if witness_slices.len() < 3 || witness_slices.len() > 4 {
        return Err(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS);
    }
    for elem in witness_slices {
        if elem.len() > MAX_WITNESS_ELEMENT_BYTES {
            return Err(BITAGILE_ERR_NULL_OR_BOUNDS);
        }
    }

    let cb_bytes = witness_slices
        .last()
        .copied()
        .ok_or(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS)?;
    let leaf_script = witness_slices
        .get(witness_slices.len().saturating_sub(2))
        .copied()
        .ok_or(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS)?;

    // Check control block geometry first, then S2 circuit breaker before Merkle/crypto work.
    let cb = CompactControlBlock::from_bytes(cb_bytes).map_err(|e| map_wallet_error(&e))?;
    let state = resolved.state_for_leaf(cb.leaf_version)?;
    if state == SuiteLifecycleState::DisabledS2 {
        return Err(BITAGILE_ERR_SUITE_DISABLED);
    }
    let is_s1 = state == SuiteLifecycleState::IsolatedS1;

    // Fast direct delegation to agile_p2mr_wallet::verify_p2mr_spend under default leaf profile
    // whenever 0xc0 uses a standard 64-byte SIGHASH_DEFAULT signature.
    let sig_len = witness_slices.first().map_or(0, |s| s.len());
    let can_delegate_direct = resolved.leaf_profile == BITAGILE_LEAF_PROFILE_DEFAULT
        && (cb.leaf_version != LEAF_VERSION_CLASSICAL || sig_len != 65);
    if can_delegate_direct {
        let base_vcu = verify_p2mr_spend(merkle_root, sighash, witness_slices)
            .map_err(|e| map_wallet_error(&e))?;
        let total_vcu = if is_s1 {
            base_vcu
                .checked_add(resolved.s1_vcu_surcharge)
                .ok_or(BITAGILE_ERR_VCU_BUDGET_EXCEEDED)?
        } else {
            base_vcu
        };
        if total_vcu > resolved.effective_max_vcu {
            return Err(BITAGILE_ERR_VCU_BUDGET_EXCEEDED);
        }
        return Ok((total_vcu, is_s1));
    }

    // Collision-free (0xc8, 0xca) profile or 65-byte BIP-342 sighash-tagged 0xc0 spend:
    cb.verify_inclusion(leaf_script, merkle_root)
        .map_err(|e| map_wallet_error(&e))?;

    if cb.leaf_version == LEAF_VERSION_CLASSICAL {
        if witness_slices.len() != 3
            || leaf_script.len() != 34
            || leaf_script.first().copied() != Some(OP_PUSHBYTES_32)
            || leaf_script.get(33).copied() != Some(OP_CHECKSIG)
        {
            return Err(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS);
        }
        let pk_slice = leaf_script
            .get(1..33)
            .ok_or(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS)?;
        let mut xonly_pk = [0u8; 32];
        xonly_pk.copy_from_slice(pk_slice);
        let sig = witness_slices
            .first()
            .copied()
            .ok_or(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS)?;
        verify_schnorr_core(&xonly_pk, sighash, sig, resolved)
    } else {
        if witness_slices.len() != 4
            || leaf_script.len() != 36
            || leaf_script.first().copied() != Some(OP_PUSHBYTES_1)
            || leaf_script.get(2).copied() != Some(OP_PUSHBYTES_32)
            || leaf_script.get(35).copied() != Some(OP_CHECKAGILESIG)
        {
            return Err(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS);
        }
        let alg_tag = leaf_script
            .get(1)
            .copied()
            .ok_or(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS)?;
        let pk_commit = leaf_script
            .get(3..35)
            .ok_or(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS)?;
        let sig = witness_slices
            .first()
            .copied()
            .ok_or(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS)?;
        let raw_pk = witness_slices
            .get(1)
            .copied()
            .ok_or(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS)?;
        dispatch_op_checkagilesig(
            cb.leaf_version,
            alg_tag,
            pk_commit,
            raw_pk,
            sighash,
            sig,
            resolved,
        )
    }
}

/// Single-input Witness v2 `P2MR` verifier delegating directly to `agile-p2mr-wallet` & `agile-primitives`.
#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn bitagile_verify_p2mr_witness(
    merkle_root_32: *const u8,
    sighash_32: *const u8,
    witness_items: *const BitAgileByteSlice,
    witness_len: usize,
    policy: *const BitAgilePolicyConfig,
    out_vcu: *mut u32,
    out_is_s1: *mut u8,
) -> i32 {
    guard_ffi(|| {
        if out_vcu.is_null() || !out_vcu.is_aligned() || out_is_s1.is_null() {
            return Err(BITAGILE_ERR_NULL_OR_BOUNDS);
        }
        let merkle_root = read_fixed_32(merkle_root_32)?;
        let sighash = read_fixed_32(sighash_32)?;
        let raw_witness =
            read_struct_slice(witness_items, witness_len, BITAGILE_FFI_MAX_WITNESS_ITEMS)?;
        let raw_policy = read_struct_ref(policy)?;
        let resolved = ResolvedPolicy::from_raw(raw_policy)?;

        let mut slices = Vec::with_capacity(raw_witness.len());
        for item in raw_witness {
            let s = read_byte_slice(item.ptr, item.len, MAX_WITNESS_ELEMENT_BYTES)?;
            slices.push(s);
        }

        let (vcu, is_s1) = verify_single_witness_inner(&merkle_root, &sighash, &slices, &resolved)?;
        write_out_u32(out_vcu, vcu)?;
        write_out_u8(out_is_s1, u8::from(is_s1))?;
        Ok(BITAGILE_OK)
    })
}

fn expected_base_vcu_for_input(
    leaf_version: u8,
    leaf_script: &[u8],
    resolved: &ResolvedPolicy,
) -> Result<u32, i32> {
    if leaf_version == LEAF_VERSION_CLASSICAL {
        Ok(SchnorrSecp256k1Suite::VCU_COST)
    } else {
        let alg_tag = leaf_script
            .get(1)
            .copied()
            .ok_or(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS)?;
        if leaf_version == resolved.lattice_leaf_version && alg_tag == MlDsa44Suite::ALG_TAG {
            Ok(MlDsa44Suite::VCU_COST)
        } else if leaf_version == resolved.hash_leaf_version
            && alg_tag == SlhDsaSha2_128sSuite::ALG_TAG
        {
            Ok(SlhDsaSha2_128sSuite::VCU_COST)
        } else {
            Err(BITAGILE_ERR_UNSUPPORTED_SUITE)
        }
    }
}

/// Multi-input transaction & VCU ceiling verifier wrapping [`agile_p2mr_wallet::verify_agile_transaction`].
#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn bitagile_verify_transaction(
    inputs_ptr: *const BitAgileTxInputFfi,
    inputs_len: usize,
    outputs_ptr: *const BitAgileByteSlice,
    outputs_len: usize,
    policy: *const BitAgilePolicyConfig,
    out_total_vcu: *mut u32,
    out_s1_drain_enforced: *mut u8,
) -> i32 {
    guard_ffi(|| {
        if out_total_vcu.is_null() || !out_total_vcu.is_aligned() || out_s1_drain_enforced.is_null()
        {
            return Err(BITAGILE_ERR_NULL_OR_BOUNDS);
        }
        if inputs_len == 0 {
            return Err(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS);
        }

        let raw_inputs = read_struct_slice(inputs_ptr, inputs_len, BITAGILE_FFI_MAX_TX_IO_ITEMS)?;
        let raw_outputs =
            read_struct_slice(outputs_ptr, outputs_len, BITAGILE_FFI_MAX_TX_IO_ITEMS)?;
        let raw_policy = read_struct_ref(policy)?;
        let resolved = ResolvedPolicy::from_raw(raw_policy)?;

        let mut outputs = Vec::with_capacity(raw_outputs.len());
        for out_item in raw_outputs {
            let bytes = read_byte_slice(out_item.ptr, out_item.len, BITAGILE_FFI_MAX_SLICE_BYTES)?;
            outputs.push(TxOutputScript::from_raw(bytes.to_vec()));
        }

        let mut tx_inputs = Vec::with_capacity(raw_inputs.len());
        let mut has_65b_schnorr = false;
        for in_item in raw_inputs {
            let expected_merkle_root = read_fixed_32(in_item.expected_merkle_root_32)?;
            let sighash = read_fixed_32(in_item.sighash_32)?;
            let wit_items = read_struct_slice(
                in_item.witness_items,
                in_item.witness_len,
                BITAGILE_FFI_MAX_WITNESS_ITEMS,
            )?;
            let mut witness_stack = Vec::with_capacity(wit_items.len());
            for (idx, w) in wit_items.iter().enumerate() {
                let elem = read_byte_slice(w.ptr, w.len, MAX_WITNESS_ELEMENT_BYTES)?;
                if idx == 0 && wit_items.len() == 3 && elem.len() == 65 {
                    has_65b_schnorr = true;
                }
                witness_stack.push(elem.to_vec());
            }
            tx_inputs.push(AgileTxInput {
                expected_merkle_root,
                sighash,
                witness_stack,
            });
        }

        // Direct delegation to agile_p2mr_wallet::verify_agile_transaction on default profile!
        if resolved.leaf_profile == BITAGILE_LEAF_PROFILE_DEFAULT
            && resolved.s1_vcu_surcharge == 0
            && resolved.effective_max_vcu == MAX_BLOCK_VCU
            && !has_65b_schnorr
        {
            let wallet_policy = resolved.to_wallet_health_policy();
            let report = verify_agile_transaction(&tx_inputs, &outputs, &wallet_policy)
                .map_err(|e| map_wallet_error(&e))?;
            write_out_u32(out_total_vcu, report.total_vcu)?;
            write_out_u8(out_s1_drain_enforced, u8::from(report.s1_drain_enforced))?;
            return Ok(BITAGILE_OK);
        }

        // Extended profile path ((0xc8, 0xca) BIP-441 mode, custom VCU budget/surcharge, or 65B sighash):
        // Follows the exact 5-step deterministic precedence of verify_agile_transaction.
        let mut has_s1_input = false;
        let mut parsed_cbs = Vec::with_capacity(tx_inputs.len());
        let mut planned_vcus = Vec::with_capacity(tx_inputs.len());

        for input in &tx_inputs {
            if input.witness_stack.len() < 3 || input.witness_stack.len() > 4 {
                return Err(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS);
            }
            let cb_bytes = input
                .witness_stack
                .last()
                .ok_or(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS)?;
            let cb = CompactControlBlock::from_bytes(cb_bytes).map_err(|e| map_wallet_error(&e))?;
            let state = resolved.state_for_leaf(cb.leaf_version)?;
            match state {
                SuiteLifecycleState::DisabledS2 => return Err(BITAGILE_ERR_SUITE_DISABLED),
                SuiteLifecycleState::IsolatedS1 => has_s1_input = true,
                SuiteLifecycleState::ActiveS0 => {}
            }
            let script = input
                .witness_stack
                .get(input.witness_stack.len().saturating_sub(2))
                .ok_or(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS)?;
            let base_vcu = expected_base_vcu_for_input(cb.leaf_version, script, &resolved)?;
            let input_vcu = if state == SuiteLifecycleState::IsolatedS1 {
                base_vcu
                    .checked_add(resolved.s1_vcu_surcharge)
                    .ok_or(BITAGILE_ERR_VCU_BUDGET_EXCEEDED)?
            } else {
                base_vcu
            };
            parsed_cbs.push(cb);
            planned_vcus.push(input_vcu);
        }

        if has_s1_input {
            check_s1_drain_outputs_inner(&outputs)?;
        }

        for (input, cb) in tx_inputs.iter().zip(&parsed_cbs) {
            let script = input
                .witness_stack
                .get(input.witness_stack.len().saturating_sub(2))
                .ok_or(BITAGILE_ERR_MALFORMED_SCRIPT_OR_WITNESS)?;
            cb.verify_inclusion(script, &input.expected_merkle_root)
                .map_err(|e| map_wallet_error(&e))?;
        }

        let mut total_vcu: u32 = 0;
        for &vcu in &planned_vcus {
            total_vcu = total_vcu
                .checked_add(vcu)
                .ok_or(BITAGILE_ERR_VCU_BUDGET_EXCEEDED)?;
            if total_vcu > resolved.effective_max_vcu {
                return Err(BITAGILE_ERR_VCU_BUDGET_EXCEEDED);
            }
        }

        for input in &tx_inputs {
            let refs: Vec<&[u8]> = input.witness_stack.iter().map(Vec::as_slice).collect();
            let _ = verify_single_witness_inner(
                &input.expected_merkle_root,
                &input.sighash,
                &refs,
                &resolved,
            )?;
        }

        write_out_u32(out_total_vcu, total_vcu)?;
        write_out_u8(out_s1_drain_enforced, u8::from(has_s1_input))?;
        Ok(BITAGILE_OK)
    })
}

/// FFI panic-containment self-test (Spec 04 §3.2 rule 1):
/// triggers an explicit Rust `panic!` inside `catch_unwind` when `trigger_panic != 0`
/// and proves `-1` ([`BITAGILE_ERR_PANIC`]) is returned cleanly across `extern "C"`.
#[no_mangle]
pub extern "C" fn bitagile_ffi_self_test_catch_unwind(trigger_panic: u8) -> i32 {
    guard_ffi(|| {
        assert!(
            trigger_panic == 0,
            "intentional FFI panic self-test (Spec 04 §3.2 rule 1)"
        );
        Ok(BITAGILE_OK)
    })
}
