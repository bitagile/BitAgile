use std::collections::BTreeMap;

use agile_primitives::{
    AgileCryptoSuite, MlDsa44Suite, SchnorrSecp256k1Suite, SignContext, SlhDsaSha2_128sSuite,
    SuiteLifecycleState,
};

use crate::error::AgileWalletError;
use crate::hd_derivation::AddressKeyBundle;
use crate::p2mr_tree::{
    decode_p2mr_script_pubkey, encode_p2mr_script_pubkey, verify_p2mr_spend, AgileLeaf,
    CompactControlBlock, CompiledP2mrLeaf, P2mrTree, P2mrTreeBuilder, LEAF_VERSION_CLASSICAL,
    LEAF_VERSION_HASH, LEAF_VERSION_LATTICE, MAX_WITNESS_ELEMENT_BYTES,
};

#[cfg(any(test, feature = "test-mock-stateful"))]
use crate::counter_store::{AtomicCounterStore, MockStatefulSigner};

/// Per-block Verification Cost Unit (`VCU`) ceiling (Spec 02 §4: `80,000 VCU = 400 ms`).
pub const MAX_BLOCK_VCU: u32 = 80_000;

/// Standard Bitcoin `OP_RETURN` opcode (`0x6a`), exempt from the `S1` drain-only rule.
pub const OP_RETURN: u8 = 0x6a;

/// Mapping from `leaf_version` (`0xc0`, `0xc2`, `0xc4`) to [`SuiteLifecycleState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteHealthPolicy {
    states: BTreeMap<u8, SuiteLifecycleState>,
}

impl Default for SuiteHealthPolicy {
    fn default() -> Self {
        Self::all_active_s0()
    }
}

impl SuiteHealthPolicy {
    /// Initializes all v1 suites (`0xc0`, `0xc2`, `0xc4`) to [`SuiteLifecycleState::ActiveS0`].
    #[must_use]
    pub fn all_active_s0() -> Self {
        let mut states = BTreeMap::new();
        states.insert(LEAF_VERSION_CLASSICAL, SuiteLifecycleState::ActiveS0);
        states.insert(LEAF_VERSION_LATTICE, SuiteLifecycleState::ActiveS0);
        states.insert(LEAF_VERSION_HASH, SuiteLifecycleState::ActiveS0);
        Self { states }
    }

    /// Updates the lifecycle state for `suite_id` (`leaf_version`).
    pub fn set_state(&mut self, suite_id: u8, state: SuiteLifecycleState) {
        self.states.insert(suite_id, state);
        tracing::info!(
            suite_id = %format_args!("{suite_id:#04x}"),
            ?state,
            "suite lifecycle state updated in SuiteHealthPolicy"
        );
    }

    /// Queries the current lifecycle state for `suite_id` (unknown suites default to `DisabledS2` in wallet policy).
    #[must_use]
    pub fn state_of(&self, suite_id: u8) -> SuiteLifecycleState {
        self.states
            .get(&suite_id)
            .copied()
            .unwrap_or(SuiteLifecycleState::DisabledS2)
    }
}

/// Classification of a transaction output script for `S1` drain-only enforcement (Spec 02 §2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputScriptKind {
    /// Provably unspendable `OP_RETURN` data output (`0x6a ...`), permitted during `S1` drain.
    OpReturn,
    /// Witness v2 `P2MR` output (`0x52 0x20 <32-byte Merkle root>`), permitted during `S1` drain.
    WitnessV2P2mr([u8; 32]),
    /// Legacy or un-upgraded output (`P2PK`, `P2PKH`, `P2WPKH`, `P2SH`, `P2WSH`, `P2TR`),
    /// forbidden when any transaction input spends an `IsolatedS1` suite.
    LegacyOrUnupgraded,
}

/// Serialized transaction output `scriptPubKey` inspected by the `S1` drain guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOutputScript {
    raw: Vec<u8>,
}

impl TxOutputScript {
    /// Wraps raw `scriptPubKey` bytes.
    #[must_use]
    pub fn from_raw(raw: Vec<u8>) -> Self {
        Self { raw }
    }

    /// Constructs a Witness v2 `P2MR` output script (`0x52 0x20 <32-byte root>`).
    #[must_use]
    pub fn p2mr_from_root(merkle_root: &[u8; 32]) -> Self {
        Self {
            raw: encode_p2mr_script_pubkey(merkle_root).to_vec(),
        }
    }

    /// Constructs an `OP_RETURN` data carrier output script (`0x6a <len> <payload>`).
    #[must_use]
    pub fn op_return(payload: &[u8]) -> Self {
        let mut raw = Vec::with_capacity(2 + payload.len());
        raw.push(OP_RETURN);
        let push_len = u8::try_from(payload.len()).unwrap_or(75);
        raw.push(push_len);
        raw.extend_from_slice(&payload[..usize::from(push_len)]);
        Self { raw }
    }

    /// Constructs a legacy SegWit v0 `P2WPKH` output (`0x00 0x14 <20-byte hash>`).
    #[must_use]
    pub fn legacy_p2wpkh(pubkey_hash_20: &[u8; 20]) -> Self {
        let mut raw = Vec::with_capacity(22);
        raw.push(0x00);
        raw.push(0x14);
        raw.extend_from_slice(pubkey_hash_20);
        Self { raw }
    }

    /// Constructs a legacy SegWit v1 Taproot `P2TR` output (`0x51 0x20 <32-byte key>`).
    #[must_use]
    pub fn legacy_p2tr(tweaked_key_32: &[u8; 32]) -> Self {
        let mut raw = Vec::with_capacity(34);
        raw.push(0x51);
        raw.push(0x20);
        raw.extend_from_slice(tweaked_key_32);
        Self { raw }
    }

    /// Returns the raw `scriptPubKey` bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Classifies this output script under Spec 02 §2.1 `S1` drain-only rules.
    #[must_use]
    pub fn classify(&self) -> OutputScriptKind {
        if self.raw.first().copied() == Some(OP_RETURN) {
            return OutputScriptKind::OpReturn;
        }
        if let Ok(root) = decode_p2mr_script_pubkey(&self.raw) {
            return OutputScriptKind::WitnessV2P2mr(root);
        }
        OutputScriptKind::LegacyOrUnupgraded
    }
}

/// Guard attached whenever [`FailoverSelector`] falls back to an [`SuiteLifecycleState::IsolatedS1`] leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S1DrainRequirement {
    /// Suite (`leaf_version`) whose `S1` isolation triggered the drain-only rule.
    pub isolated_suite_id: u8,
}

/// Leaf chosen by [`FailoverSelector::select_spend_leaf`] with cost metrics and `S1` guard metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedSpendLeaf {
    pub compiled_leaf: CompiledP2mrLeaf,
    pub lifecycle_state: SuiteLifecycleState,
    /// Estimated virtual bytes: `(witness_bytes + control_block_bytes + 3) / 4`.
    pub estimated_vbytes: usize,
    pub vcu_cost: u32,
    pub s1_drain_requirement: Option<S1DrainRequirement>,
}

/// Signed spend witness and routing telemetry produced by [`FailoverSelector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendPackage {
    pub selected: SelectedSpendLeaf,
    /// Serialized P2MR input witness stack (`[sig, script, cb]` for `0xc0`, `[sig, pk, script, cb]` for `0xc2`/`0xc4`).
    pub witness_stack: Vec<Vec<u8>>,
}

/// Outcome of a stateful-first `0xc4` spend attempt with automatic stateless `SLH-DSA-SHA2-128s` fallback.
#[cfg(any(test, feature = "test-mock-stateful"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatefulOrFallbackOutcome {
    /// Durable [`crate::counter_store::CounterLease`] succeeded and `MockStatefulSigner` produced a compact stateful signature.
    StatefulMockSigned {
        allocated_counter: u32,
        mock_signature: Vec<u8>,
    },
    /// Counter WAL detected rollback/corruption/taint (`CounterRollbackDetected`), tainted the key,
    /// and transparently produced a valid stateless `0xc4` `SLH-DSA-SHA2-128s` `P2MR` [`SpendPackage`].
    StatelessSlhDsaFallback(SpendPackage),
}

/// Transaction input descriptor passed to [`verify_agile_transaction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgileTxInput {
    /// 32-byte Witness v2 `P2MR` Merkle root from the spent UTXO's `scriptPubKey`.
    pub expected_merkle_root: [u8; 32],
    /// 32-byte BIP-341 compatible signature digest for this input.
    pub sighash: [u8; 32],
    /// Raw witness stack elements for this input.
    pub witness_stack: Vec<Vec<u8>>,
}

/// Summary returned by [`verify_agile_transaction`] on valid consensus/policy verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxVerificationReport {
    /// Total `VCU` consumed across all verified `P2MR` inputs (`<= 80,000 VCU`).
    pub total_vcu: u32,
    /// True if one or more inputs spent an `IsolatedS1` suite under valid `P2MR` drain rules.
    pub s1_drain_enforced: bool,
    /// Per-input `VCU` breakdown in input order.
    pub per_input_vcu: Vec<u32>,
}

/// Lifecycle-aware `S0 / S1 / S2` path selector and self-healing drain helper (Spec 01 §5, Spec 02 §2).
#[derive(Debug, Default, Clone, Copy)]
pub struct FailoverSelector;

impl FailoverSelector {
    /// Deterministically selects the optimal spend leaf from `tree` under `policy`:
    /// 1. Drops all leaves in `DisabledS2`.
    /// 2. Prefers `ActiveS0` leaves ordered by lowest `estimated_vbytes = (witness_bytes + control_block_bytes + 3) / 4`.
    /// 3. Falls back to `IsolatedS1` leaves only if no `ActiveS0` leaf exists, attaching [`S1DrainRequirement`].
    pub fn select_spend_leaf(
        tree: &P2mrTree,
        policy: &SuiteHealthPolicy,
    ) -> Result<SelectedSpendLeaf, AgileWalletError> {
        let mut active_candidates: Vec<SelectedSpendLeaf> = Vec::new();
        let mut isolated_candidates: Vec<SelectedSpendLeaf> = Vec::new();
        let mut skipped_degraded_or_disabled = false;

        for entry in tree.leaves() {
            let suite_id = entry.leaf.leaf_version;
            let state = policy.state_of(suite_id);
            let cb_len = entry.control_block.to_bytes().len();
            let estimated_vbytes = entry
                .leaf
                .estimated_witness_bytes
                .saturating_add(cb_len)
                .saturating_add(3)
                / 4;
            let vcu_cost = vcu_for_leaf(entry.leaf.leaf_version, entry.leaf.alg_tag)?;

            tracing::debug!(
                suite_id = %format_args!("{suite_id:#04x}"),
                leaf_depth = entry.control_block.depth(),
                estimated_vbytes,
                vcu_cost,
                ?state,
                "scored P2MR candidate spend leaf"
            );

            match state {
                SuiteLifecycleState::ActiveS0 => {
                    active_candidates.push(SelectedSpendLeaf {
                        compiled_leaf: entry.clone(),
                        lifecycle_state: state,
                        estimated_vbytes,
                        vcu_cost,
                        s1_drain_requirement: None,
                    });
                }
                SuiteLifecycleState::IsolatedS1 => {
                    skipped_degraded_or_disabled = true;
                    isolated_candidates.push(SelectedSpendLeaf {
                        compiled_leaf: entry.clone(),
                        lifecycle_state: state,
                        estimated_vbytes,
                        vcu_cost,
                        s1_drain_requirement: Some(S1DrainRequirement {
                            isolated_suite_id: suite_id,
                        }),
                    });
                }
                SuiteLifecycleState::DisabledS2 => {
                    skipped_degraded_or_disabled = true;
                }
            }
        }

        let sort_key = |c: &SelectedSpendLeaf| {
            (
                c.estimated_vbytes,
                c.vcu_cost,
                c.compiled_leaf.leaf.leaf_version,
                c.compiled_leaf.leaf.alg_tag,
            )
        };

        if !active_candidates.is_empty() {
            active_candidates.sort_by_key(sort_key);
            let chosen = active_candidates.remove(0);
            if skipped_degraded_or_disabled {
                tracing::warn!(
                    suite_id = %format_args!("{:#04x}", chosen.compiled_leaf.leaf.leaf_version),
                    leaf_depth = chosen.compiled_leaf.control_block.depth(),
                    vbytes = chosen.estimated_vbytes,
                    vcu = chosen.vcu_cost,
                    "degraded/disabled primary suite bypassed; failed over to backup ActiveS0 leaf"
                );
            }
            return Ok(chosen);
        }

        if !isolated_candidates.is_empty() {
            isolated_candidates.sort_by_key(sort_key);
            let chosen = isolated_candidates.remove(0);
            tracing::warn!(
                suite_id = %format_args!("{:#04x}", chosen.compiled_leaf.leaf.leaf_version),
                leaf_depth = chosen.compiled_leaf.control_block.depth(),
                vbytes = chosen.estimated_vbytes,
                vcu = chosen.vcu_cost,
                "no ActiveS0 leaf available; spending IsolatedS1 leaf with mandatory P2MR drain guard"
            );
            return Ok(chosen);
        }

        tracing::error!("all P2MR leaves are DisabledS2; cannot construct spend");
        Err(AgileWalletError::NoViableSpendLeaf)
    }

    /// Selects the optimal spend leaf, enforces `S1` drain-only output rules when applicable,
    /// signs `sighash` deterministically, and returns the ready-to-broadcast [`SpendPackage`].
    pub fn build_spend_package(
        bundle: &AddressKeyBundle,
        sighash: &[u8; 32],
        outputs: &[TxOutputScript],
        policy: &SuiteHealthPolicy,
    ) -> Result<SpendPackage, AgileWalletError> {
        let selected = Self::select_spend_leaf(&bundle.tree, policy)?;
        if selected.s1_drain_requirement.is_some() {
            validate_s1_drain_outputs(outputs)?;
        }

        let witness_stack = sign_compiled_leaf(bundle, &selected.compiled_leaf, sighash)?;
        Ok(SpendPackage {
            selected,
            witness_stack,
        })
    }

    /// Builds a post-migration self-healing Witness v2 `P2MR` tree omitting any `IsolatedS1` or
    /// `DisabledS2` suites (for example pairing `0xc2` `ML-DSA-44` + `0xc4` `SLH-DSA-SHA2-128s`
    /// when `0xc0` Schnorr enters `S1`, per Spec 01 §3.3 & §5 rule 4).
    pub fn build_self_healing_change_tree(
        bundle: &AddressKeyBundle,
        policy: &SuiteHealthPolicy,
    ) -> Result<P2mrTree, AgileWalletError> {
        let mut builder = P2mrTreeBuilder::new();
        if policy.state_of(LEAF_VERSION_CLASSICAL) == SuiteLifecycleState::ActiveS0 {
            builder = builder.add_leaf(AgileLeaf::new_classical_schnorr(
                &bundle.schnorr.public_key,
            )?)?;
        }
        if policy.state_of(LEAF_VERSION_LATTICE) == SuiteLifecycleState::ActiveS0 {
            builder = builder.add_leaf(AgileLeaf::from_suite_public_key(
                &MlDsa44Suite,
                &bundle.mldsa44.public_key,
            )?)?;
        }
        if policy.state_of(LEAF_VERSION_HASH) == SuiteLifecycleState::ActiveS0 {
            builder = builder.add_leaf(AgileLeaf::from_suite_public_key(
                &SlhDsaSha2_128sSuite,
                &bundle.slhdsa_sha2_128s.public_key,
            )?)?;
        }
        builder.build()
    }

    /// Exercises the stateful `0xc4` WAL capability-token path (`MockStatefulSigner`),
    /// catching `AgileWalletError::CounterRollbackDetected` and transparently falling back
    /// to the stateless `0xc4` `SLH-DSA-SHA2-128s` `P2MR` leaf on the exact same UTXO tree.
    #[cfg(any(test, feature = "test-mock-stateful"))]
    pub fn sign_stateful_with_stateless_fallback(
        bundle: &AddressKeyBundle,
        sighash: &[u8; 32],
        outputs: &[TxOutputScript],
        policy: &SuiteHealthPolicy,
        counter_store: &mut AtomicCounterStore,
    ) -> Result<StatefulOrFallbackOutcome, AgileWalletError> {
        if policy.state_of(LEAF_VERSION_HASH) == SuiteLifecycleState::DisabledS2 {
            return Err(AgileWalletError::SuiteDisabled(LEAF_VERSION_HASH));
        }
        if policy.state_of(LEAF_VERSION_HASH) == SuiteLifecycleState::IsolatedS1 {
            validate_s1_drain_outputs(outputs)?;
        }

        let key_id = SlhDsaSha2_128sSuite.pk_commitment(&bundle.slhdsa_sha2_128s.public_key)?;
        match counter_store.advance_and_lock(&key_id) {
            Ok(lease) => {
                let allocated_counter = lease.allocated_counter();
                let mock_signer = MockStatefulSigner::new(key_id);
                let mock_signature = mock_signer.sign_with_lease(
                    &bundle.slhdsa_sha2_128s.secret_key,
                    sighash,
                    lease,
                )?;
                Ok(StatefulOrFallbackOutcome::StatefulMockSigned {
                    allocated_counter,
                    mock_signature,
                })
            }
            Err(AgileWalletError::CounterRollbackDetected) => {
                let slh_entry = bundle
                    .tree
                    .find_leaf(LEAF_VERSION_HASH, SlhDsaSha2_128sSuite::ALG_TAG)
                    .ok_or(AgileWalletError::NoViableSpendLeaf)?
                    .clone();
                let cb_len = slh_entry.control_block.to_bytes().len();
                let estimated_vbytes = slh_entry
                    .leaf
                    .estimated_witness_bytes
                    .saturating_add(cb_len)
                    .saturating_add(3)
                    / 4;
                let vcu_cost = SlhDsaSha2_128sSuite::VCU_COST;
                let state = policy.state_of(LEAF_VERSION_HASH);

                tracing::warn!(
                    suite_id = "0xc4",
                    leaf_depth = slh_entry.control_block.depth(),
                    vbytes = estimated_vbytes,
                    vcu = vcu_cost,
                    "CounterRollbackDetected -> StatelessFallback: switching to 0xc4 SLH-DSA-SHA2-128s leaf"
                );

                let witness_stack = sign_compiled_leaf(bundle, &slh_entry, sighash)?;
                let s1_drain_requirement = if state == SuiteLifecycleState::IsolatedS1 {
                    Some(S1DrainRequirement {
                        isolated_suite_id: LEAF_VERSION_HASH,
                    })
                } else {
                    None
                };
                Ok(StatefulOrFallbackOutcome::StatelessSlhDsaFallback(
                    SpendPackage {
                        selected: SelectedSpendLeaf {
                            compiled_leaf: slh_entry,
                            lifecycle_state: state,
                            estimated_vbytes,
                            vcu_cost,
                            s1_drain_requirement,
                        },
                        witness_stack,
                    },
                ))
            }
            Err(other) => Err(other),
        }
    }
}

/// Validates lifecycle circuit-breaker policy (`S2` rejection, `S1` drain-only output rule,
/// and `<= 80,000 VCU` block budget) for a spend transaction without re-running signature math.
pub fn validate_spend_transaction_policy(
    spent_suites_and_vcus: &[(u8, u32)],
    outputs: &[TxOutputScript],
    policy: &SuiteHealthPolicy,
) -> Result<(u32, bool), AgileWalletError> {
    let mut has_s1_input = false;
    let mut total_vcu: u32 = 0;

    for &(suite_id, vcu) in spent_suites_and_vcus {
        match policy.state_of(suite_id) {
            SuiteLifecycleState::DisabledS2 => {
                return Err(AgileWalletError::SuiteDisabled(suite_id));
            }
            SuiteLifecycleState::IsolatedS1 => {
                has_s1_input = true;
            }
            SuiteLifecycleState::ActiveS0 => {}
        }
        total_vcu = total_vcu
            .checked_add(vcu)
            .ok_or(AgileWalletError::VcuBudgetExceeded {
                total_vcu: u32::MAX,
                max_vcu: MAX_BLOCK_VCU,
            })?;
        if total_vcu > MAX_BLOCK_VCU {
            return Err(AgileWalletError::VcuBudgetExceeded {
                total_vcu,
                max_vcu: MAX_BLOCK_VCU,
            });
        }
    }

    if has_s1_input {
        validate_s1_drain_outputs(outputs)?;
    }

    Ok((total_vcu, has_s1_input))
}

/// Full transaction-level consensus & policy verifier following the 5-step deterministic
/// error precedence in `.trellis/spec/backend/error-handling.md`:
/// 1. Check witness bounds + control-block geometry and reject `S2` disabled suites (`SuiteDisabled`).
/// 2. Enforce `S1` drain-only output rule across all non-`OP_RETURN` outputs (`InvalidS1DrainOutput`).
/// 3. Reconstruct and constant-time verify `P2MR` Merkle inclusion.
/// 4. Accumulate and enforce `VCU <= 80,000` budget (`VcuBudgetExceeded`).
/// 5. Execute cryptographic signature verification (`verify_p2mr_spend`).
pub fn verify_agile_transaction(
    inputs: &[AgileTxInput],
    outputs: &[TxOutputScript],
    policy: &SuiteHealthPolicy,
) -> Result<TxVerificationReport, AgileWalletError> {
    let mut has_s1_input = false;
    let mut parsed_cbs = Vec::with_capacity(inputs.len());
    let mut expected_vcus = Vec::with_capacity(inputs.len());

    // Step 1 & 2a: Validate structural ceilings, parse control blocks, and check S2 / S1 flags first.
    for input in inputs {
        if input.witness_stack.len() < 3 || input.witness_stack.len() > 4 {
            return Err(AgileWalletError::MalformedWitness(
                "P2MR witness stack must contain 3 or 4 elements",
            ));
        }
        for elem in &input.witness_stack {
            if elem.len() > MAX_WITNESS_ELEMENT_BYTES {
                return Err(AgileWalletError::MalformedWitness(
                    "witness element exceeds 16,384-byte DoS ceiling",
                ));
            }
        }
        let cb_bytes = input
            .witness_stack
            .last()
            .ok_or(AgileWalletError::MalformedWitness("missing control block"))?;
        let cb = CompactControlBlock::from_bytes(cb_bytes)?;
        match policy.state_of(cb.leaf_version) {
            SuiteLifecycleState::DisabledS2 => {
                return Err(AgileWalletError::SuiteDisabled(cb.leaf_version));
            }
            SuiteLifecycleState::IsolatedS1 => {
                has_s1_input = true;
            }
            SuiteLifecycleState::ActiveS0 => {}
        }

        let script = input
            .witness_stack
            .get(input.witness_stack.len() - 2)
            .ok_or(AgileWalletError::MalformedWitness("missing leaf script"))?;
        let alg_tag = if cb.leaf_version == LEAF_VERSION_CLASSICAL {
            SchnorrSecp256k1Suite::ALG_TAG
        } else {
            script
                .get(1)
                .copied()
                .ok_or(AgileWalletError::MalformedLeafScript("missing alg_tag"))?
        };
        let vcu = vcu_for_leaf(cb.leaf_version, alg_tag)?;
        parsed_cbs.push(cb);
        expected_vcus.push(vcu);
    }

    // Step 2b: Enforce S1 drain-only output constraint before expensive crypto.
    if has_s1_input {
        validate_s1_drain_outputs(outputs)?;
    }

    // Step 3: Constant-time Merkle root inclusion check for all inputs.
    for (input, cb) in inputs.iter().zip(&parsed_cbs) {
        let script = &input.witness_stack[input.witness_stack.len() - 2];
        cb.verify_inclusion(script, &input.expected_merkle_root)?;
    }

    // Step 4: VCU budget check (<= 80,000 VCU) before signature verification.
    let mut total_vcu: u32 = 0;
    for &vcu in &expected_vcus {
        total_vcu = total_vcu
            .checked_add(vcu)
            .ok_or(AgileWalletError::VcuBudgetExceeded {
                total_vcu: u32::MAX,
                max_vcu: MAX_BLOCK_VCU,
            })?;
        if total_vcu > MAX_BLOCK_VCU {
            return Err(AgileWalletError::VcuBudgetExceeded {
                total_vcu,
                max_vcu: MAX_BLOCK_VCU,
            });
        }
    }

    // Step 5: Execute integer-only cryptographic signature verification per input.
    let mut per_input_vcu = Vec::with_capacity(inputs.len());
    for input in inputs {
        let refs: Vec<&[u8]> = input.witness_stack.iter().map(Vec::as_slice).collect();
        let consumed = verify_p2mr_spend(&input.expected_merkle_root, &input.sighash, &refs)?;
        per_input_vcu.push(consumed);
    }

    Ok(TxVerificationReport {
        total_vcu,
        s1_drain_enforced: has_s1_input,
        per_input_vcu,
    })
}

fn validate_s1_drain_outputs(outputs: &[TxOutputScript]) -> Result<(), AgileWalletError> {
    if outputs.is_empty() {
        return Err(AgileWalletError::InvalidS1DrainOutput);
    }
    let mut has_p2mr_destination = false;
    for out in outputs {
        match out.classify() {
            OutputScriptKind::OpReturn => {}
            OutputScriptKind::WitnessV2P2mr(_) => {
                has_p2mr_destination = true;
            }
            OutputScriptKind::LegacyOrUnupgraded => {
                return Err(AgileWalletError::InvalidS1DrainOutput);
            }
        }
    }
    if !has_p2mr_destination {
        return Err(AgileWalletError::InvalidS1DrainOutput);
    }
    Ok(())
}

fn vcu_for_leaf(leaf_version: u8, alg_tag: u8) -> Result<u32, AgileWalletError> {
    match (leaf_version, alg_tag) {
        (LEAF_VERSION_CLASSICAL, SchnorrSecp256k1Suite::ALG_TAG) => {
            Ok(SchnorrSecp256k1Suite::VCU_COST)
        }
        (LEAF_VERSION_LATTICE, MlDsa44Suite::ALG_TAG) => Ok(MlDsa44Suite::VCU_COST),
        (LEAF_VERSION_HASH, SlhDsaSha2_128sSuite::ALG_TAG) => Ok(SlhDsaSha2_128sSuite::VCU_COST),
        _ => Err(AgileWalletError::UnsupportedAlgTag {
            leaf_version,
            alg_tag,
        }),
    }
}

fn sign_compiled_leaf(
    bundle: &AddressKeyBundle,
    compiled: &CompiledP2mrLeaf,
    sighash: &[u8; 32],
) -> Result<Vec<Vec<u8>>, AgileWalletError> {
    let ctx = SignContext::stateless(*sighash);
    let cb_bytes = compiled.control_block.to_bytes();

    match (compiled.leaf.leaf_version, compiled.leaf.alg_tag) {
        (LEAF_VERSION_CLASSICAL, SchnorrSecp256k1Suite::ALG_TAG) => {
            let sig = SchnorrSecp256k1Suite.sign(&bundle.schnorr.secret_key, &ctx)?;
            Ok(vec![sig, compiled.leaf.script.clone(), cb_bytes])
        }
        (LEAF_VERSION_LATTICE, MlDsa44Suite::ALG_TAG) => {
            let sig = MlDsa44Suite.sign(&bundle.mldsa44.secret_key, &ctx)?;
            Ok(vec![
                sig,
                bundle.mldsa44.public_key.clone(),
                compiled.leaf.script.clone(),
                cb_bytes,
            ])
        }
        (LEAF_VERSION_HASH, SlhDsaSha2_128sSuite::ALG_TAG) => {
            let sig = SlhDsaSha2_128sSuite.sign(&bundle.slhdsa_sha2_128s.secret_key, &ctx)?;
            Ok(vec![
                sig,
                bundle.slhdsa_sha2_128s.public_key.clone(),
                compiled.leaf.script.clone(),
                cb_bytes,
            ])
        }
        (leaf_version, alg_tag) => Err(AgileWalletError::UnsupportedAlgTag {
            leaf_version,
            alg_tag,
        }),
    }
}
