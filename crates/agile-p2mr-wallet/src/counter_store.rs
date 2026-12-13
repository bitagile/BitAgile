use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use agile_primitives::StatefulParams;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::AgileWalletError;

type HmacSha256 = Hmac<Sha256>;

/// Maximum allowed `SHRIMPS` device slot identifier (`0..=1023`, Spec 01 §4 rule 2).
pub const MAX_DEVICE_SLOT_ID: u16 = 1_023;

const RECORD_MAC_DOMAIN: &[u8] = b"BitAgile-CounterMAC-v1";
const HEADER_MAC_DOMAIN: &[u8] = b"BitAgile-CounterHeader-v1";

/// Per-device `SHRIMPS` slot isolation configuration (`device_slot_id` + 128-bit `generation_uuid`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceSlotConfig {
    /// Device slot identifier in `[0, 1023]`.
    pub device_slot_id: u16,
    /// Persistent 128-bit generation UUID for stale-backup / cross-copy detection.
    pub generation_uuid: [u8; 16],
}

impl DeviceSlotConfig {
    /// Validates `device_slot_id <= 1023` and constructs a [`DeviceSlotConfig`].
    pub fn new(device_slot_id: u16, generation_uuid: [u8; 16]) -> Result<Self, AgileWalletError> {
        if device_slot_id > MAX_DEVICE_SLOT_ID {
            return Err(AgileWalletError::CounterPersistenceFailure(format!(
                "device_slot_id {device_slot_id} exceeds MAX_DEVICE_SLOT_ID ({MAX_DEVICE_SLOT_ID})"
            )));
        }
        Ok(Self {
            device_slot_id,
            generation_uuid,
        })
    }
}

/// Zeroized 32-byte HMAC-SHA256 authentication key protecting counter WAL records.
///
/// Custom `Debug` implementation prints `"<REDACTED>"` per logging guidelines.
#[derive(Clone)]
pub struct StorageAuthKey(Zeroizing<[u8; 32]>);

impl StorageAuthKey {
    /// Wraps a 32-byte MAC key in a zeroizing container.
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for StorageAuthKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<REDACTED>")
    }
}

/// Non-cloneable, single-use capability token proving that `allocated_counter + 1`
/// was durably `fsync`ed and atomically renamed on disk prior to stateful signing.
#[derive(Debug, PartialEq, Eq)]
pub struct CounterLease {
    key_id: [u8; 32],
    device_slot_id: u16,
    allocated_counter: u32,
    _private: (),
}

impl CounterLease {
    /// Identifier of the key for which this counter index was leased.
    #[must_use]
    pub const fn key_id(&self) -> &[u8; 32] {
        &self.key_id
    }

    /// Isolated device slot in `[0, 1023]`.
    #[must_use]
    pub const fn device_slot_id(&self) -> u16 {
        self.device_slot_id
    }

    /// Allocated one-time monotonic counter index (`c` whose successor `c + 1` is already durable).
    #[must_use]
    pub const fn allocated_counter(&self) -> u32 {
        self.allocated_counter
    }

    /// Converts this lease into [`StatefulParams`] for `SignContext`.
    #[must_use]
    pub const fn to_stateful_params(&self) -> StatefulParams {
        StatefulParams {
            device_slot_id: self.device_slot_id,
            monotonic_counter: self.allocated_counter,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedKeyRecord {
    device_slot_id: u16,
    /// Next unused monotonic counter (`c + 1` after leasing `c`).
    monotonic_counter: u32,
    tainted: bool,
    state_mac_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedStoreFile {
    schema_version: u32,
    device_slot_id: u16,
    generation_uuid_hex: String,
    records: BTreeMap<String, PersistedKeyRecord>,
    header_mac_hex: String,
}

#[derive(Debug, Clone, Copy)]
struct InMemoryKeyTracker {
    next_counter: u32,
    tainted: bool,
}

/// Atomic write-ahead monotonic counter store for stateful `0xc4` hash signatures.
pub struct AtomicCounterStore {
    state_path: PathBuf,
    config: DeviceSlotConfig,
    auth_key: StorageAuthKey,
    known_keys: BTreeMap<[u8; 32], InMemoryKeyTracker>,
    store_corrupted_on_open: bool,
    io_lock: Mutex<()>,
}

impl fmt::Debug for AtomicCounterStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtomicCounterStore")
            .field("state_path", &self.state_path)
            .field("device_slot_id", &self.config.device_slot_id)
            .field("tracked_keys", &self.known_keys.len())
            .field("auth_key", &"<REDACTED>")
            .finish()
    }
}

impl AtomicCounterStore {
    /// Opens an existing counter state file or initializes a new durable empty file.
    ///
    /// If an existing file fails integrity or `generation_uuid` checks during open,
    /// the store records the corruption so any subsequent `advance_and_lock` taints
    /// the requested key and triggers automatic stateless fallback.
    pub fn open_or_init(
        state_path: impl Into<PathBuf>,
        config: DeviceSlotConfig,
        auth_key: StorageAuthKey,
    ) -> Result<Self, AgileWalletError> {
        let state_path = state_path.into();
        let mut store = Self {
            state_path: state_path.clone(),
            config,
            auth_key,
            known_keys: BTreeMap::new(),
            store_corrupted_on_open: false,
            io_lock: Mutex::new(()),
        };

        if state_path.exists() {
            match store.load_and_verify_disk_state() {
                Ok(parsed) => {
                    for (hex_id, rec) in &parsed.records {
                        if let Ok(bytes) = decode_32_hex(hex_id) {
                            store.known_keys.insert(
                                bytes,
                                InMemoryKeyTracker {
                                    next_counter: rec.monotonic_counter,
                                    tainted: rec.tainted,
                                },
                            );
                        }
                    }
                }
                Err(AgileWalletError::CounterRollbackDetected) => {
                    tracing::error!(
                        device_slot_id = store.config.device_slot_id,
                        "counter store integrity check failed on open; marking store corrupted"
                    );
                    store.store_corrupted_on_open = true;
                }
                Err(other) => return Err(other),
            }
        } else {
            let empty = store.build_authenticated_file(BTreeMap::new());
            write_atomic_synced(&store.state_path, &empty)?;
        }

        Ok(store)
    }

    /// Registers a previously known key with a minimum expected next-counter floor
    /// (for example from wallet transaction history), allowing missing-record or
    /// stale-backup detection even across process restarts.
    pub fn register_known_key(&mut self, key_id: &[u8; 32], min_next_counter: u32) {
        self.known_keys
            .entry(*key_id)
            .and_modify(|e| {
                if min_next_counter > e.next_counter {
                    e.next_counter = min_next_counter;
                }
            })
            .or_insert(InMemoryKeyTracker {
                next_counter: min_next_counter,
                tainted: false,
            });
    }

    /// Returns `true` if `key_id` has been permanently tainted against stateful signing.
    #[must_use]
    pub fn is_tainted(&self, key_id: &[u8; 32]) -> bool {
        if self.store_corrupted_on_open {
            return true;
        }
        self.known_keys.get(key_id).is_some_and(|t| t.tainted)
    }

    /// Returns the next monotonic counter value stored in memory for `key_id`, if tracked.
    #[must_use]
    pub fn next_counter(&self, key_id: &[u8; 32]) -> Option<u32> {
        self.known_keys.get(key_id).map(|t| t.next_counter)
    }

    /// Atomically increments and durably persists (`sync_all` + `rename` + parent `sync_all`)
    /// the counter for `key_id` **before** returning a [`CounterLease`].
    ///
    /// On any MAC mismatch, `generation_uuid` mismatch, truncated/deleted file, missing
    /// record for a previously registered key, stale counter rollback, or pre-existing
    /// taint, permanently marks `key_id` tainted and returns
    /// `Err(AgileWalletError::CounterRollbackDetected)`.
    pub fn advance_and_lock(
        &mut self,
        key_id: &[u8; 32],
    ) -> Result<CounterLease, AgileWalletError> {
        let guard = self.io_lock.lock().map_err(|_| {
            AgileWalletError::CounterPersistenceFailure("counter store mutex poisoned".to_string())
        })?;
        let _lockfile = acquire_advisory_lockfile(&self.state_path)?;

        let key_prefix = hex::encode(&key_id[..4]);

        if self.store_corrupted_on_open {
            drop(guard);
            return self.taint_key_and_fail(key_id, "corrupted store detected on open");
        }

        if self.known_keys.get(key_id).is_some_and(|t| t.tainted) {
            tracing::warn!(
                key_id_prefix = %key_prefix,
                device_slot_id = self.config.device_slot_id,
                "key is already marked StatefulPathTainted; rejecting stateful lease"
            );
            return Err(AgileWalletError::CounterRollbackDetected);
        }

        let mut disk_file = match self.load_and_verify_disk_state() {
            Ok(f) => f,
            Err(AgileWalletError::CounterRollbackDetected) => {
                drop(guard);
                return self.taint_key_and_fail(key_id, "on-disk MAC/generation/format tamper");
            }
            Err(other) => return Err(other),
        };

        let key_hex = hex::encode(key_id);
        let prev_tracker = self.known_keys.get(key_id).copied();
        let disk_rec = disk_file.records.get(&key_hex).cloned();

        if let Some(rec) = &disk_rec {
            if rec.tainted {
                self.known_keys.insert(
                    *key_id,
                    InMemoryKeyTracker {
                        next_counter: rec.monotonic_counter,
                        tainted: true,
                    },
                );
                tracing::warn!(
                    key_id_prefix = %key_prefix,
                    device_slot_id = self.config.device_slot_id,
                    "on-disk record is marked StatefulPathTainted; rejecting stateful lease"
                );
                return Err(AgileWalletError::CounterRollbackDetected);
            }
        }

        if let Some(tracker) = prev_tracker {
            match &disk_rec {
                None if tracker.next_counter > 0 => {
                    drop(guard);
                    return self.taint_key_and_fail(
                        key_id,
                        "missing on-disk counter record for previously active key",
                    );
                }
                Some(rec) if rec.monotonic_counter < tracker.next_counter => {
                    drop(guard);
                    return self
                        .taint_key_and_fail(key_id, "stale counter snapshot rollback detected");
                }
                _ => {}
            }
        }

        let allocated_counter = disk_rec.as_ref().map_or(0, |r| r.monotonic_counter);
        let next_counter = allocated_counter.checked_add(1).ok_or_else(|| {
            AgileWalletError::CounterPersistenceFailure(
                "stateful monotonic counter u32 exhausted".to_string(),
            )
        })?;

        let record_mac = compute_record_mac(
            self.auth_key.as_bytes(),
            &self.config.generation_uuid,
            key_id,
            self.config.device_slot_id,
            next_counter,
            false,
        );
        disk_file.records.insert(
            key_hex,
            PersistedKeyRecord {
                device_slot_id: self.config.device_slot_id,
                monotonic_counter: next_counter,
                tainted: false,
                state_mac_hex: hex::encode(record_mac),
            },
        );

        let updated_file = self.build_authenticated_file(disk_file.records);
        // Critical durability barrier: temp write + sync_all + atomic rename + parent sync_all
        // MUST complete before constructing CounterLease.
        write_atomic_synced(&self.state_path, &updated_file)?;

        self.known_keys.insert(
            *key_id,
            InMemoryKeyTracker {
                next_counter,
                tainted: false,
            },
        );

        drop(guard);

        Ok(CounterLease {
            key_id: *key_id,
            device_slot_id: self.config.device_slot_id,
            allocated_counter,
            _private: (),
        })
    }

    fn taint_key_and_fail(
        &mut self,
        key_id: &[u8; 32],
        reason: &'static str,
    ) -> Result<CounterLease, AgileWalletError> {
        let key_prefix = hex::encode(&key_id[..4]);
        let floor_counter = self.known_keys.get(key_id).map_or(0, |t| t.next_counter);

        tracing::error!(
            key_id_prefix = %key_prefix,
            device_slot_id = self.config.device_slot_id,
            reason,
            "CounterRollbackDetected: permanently tainting key for stateless SLH-DSA fallback"
        );

        self.known_keys.insert(
            *key_id,
            InMemoryKeyTracker {
                next_counter: floor_counter,
                tainted: true,
            },
        );
        self.store_corrupted_on_open = false;

        // Best-effort durable taint write so subsequent restarts also observe the taint.
        let mut rebuilt_records = BTreeMap::new();
        for (tracked_id, tracker) in &self.known_keys {
            let mac = compute_record_mac(
                self.auth_key.as_bytes(),
                &self.config.generation_uuid,
                tracked_id,
                self.config.device_slot_id,
                tracker.next_counter,
                tracker.tainted,
            );
            rebuilt_records.insert(
                hex::encode(tracked_id),
                PersistedKeyRecord {
                    device_slot_id: self.config.device_slot_id,
                    monotonic_counter: tracker.next_counter,
                    tainted: tracker.tainted,
                    state_mac_hex: hex::encode(mac),
                },
            );
        }
        let repaired = self.build_authenticated_file(rebuilt_records);
        let _ = write_atomic_synced(&self.state_path, &repaired);

        Err(AgileWalletError::CounterRollbackDetected)
    }

    fn build_authenticated_file(
        &self,
        records: BTreeMap<String, PersistedKeyRecord>,
    ) -> PersistedStoreFile {
        let header_mac = compute_header_mac(
            self.auth_key.as_bytes(),
            &self.config.generation_uuid,
            self.config.device_slot_id,
            &records,
        );
        PersistedStoreFile {
            schema_version: 1,
            device_slot_id: self.config.device_slot_id,
            generation_uuid_hex: hex::encode(self.config.generation_uuid),
            records,
            header_mac_hex: hex::encode(header_mac),
        }
    }

    fn load_and_verify_disk_state(&self) -> Result<PersistedStoreFile, AgileWalletError> {
        if !self.state_path.exists() {
            return Err(AgileWalletError::CounterRollbackDetected);
        }
        let raw = fs::read_to_string(&self.state_path)
            .map_err(|_| AgileWalletError::CounterRollbackDetected)?;
        let parsed: PersistedStoreFile =
            serde_json::from_str(&raw).map_err(|_| AgileWalletError::CounterRollbackDetected)?;

        if parsed.schema_version != 1 || parsed.device_slot_id != self.config.device_slot_id {
            return Err(AgileWalletError::CounterRollbackDetected);
        }

        let disk_uuid = decode_16_hex(&parsed.generation_uuid_hex)
            .map_err(|()| AgileWalletError::CounterRollbackDetected)?;
        if !bool::from(disk_uuid.ct_eq(&self.config.generation_uuid)) {
            return Err(AgileWalletError::CounterRollbackDetected);
        }

        let expected_header_mac = compute_header_mac(
            self.auth_key.as_bytes(),
            &self.config.generation_uuid,
            self.config.device_slot_id,
            &parsed.records,
        );
        let disk_header_mac = decode_32_hex(&parsed.header_mac_hex)
            .map_err(|()| AgileWalletError::CounterRollbackDetected)?;
        if !bool::from(disk_header_mac.ct_eq(&expected_header_mac)) {
            return Err(AgileWalletError::CounterRollbackDetected);
        }

        for (hex_id, rec) in &parsed.records {
            if rec.device_slot_id != self.config.device_slot_id {
                return Err(AgileWalletError::CounterRollbackDetected);
            }
            let key_id =
                decode_32_hex(hex_id).map_err(|()| AgileWalletError::CounterRollbackDetected)?;
            let expected_mac = compute_record_mac(
                self.auth_key.as_bytes(),
                &self.config.generation_uuid,
                &key_id,
                rec.device_slot_id,
                rec.monotonic_counter,
                rec.tainted,
            );
            let disk_mac = decode_32_hex(&rec.state_mac_hex)
                .map_err(|()| AgileWalletError::CounterRollbackDetected)?;
            if !bool::from(disk_mac.ct_eq(&expected_mac)) {
                return Err(AgileWalletError::CounterRollbackDetected);
            }
        }

        Ok(parsed)
    }
}

fn compute_record_mac(
    auth_key: &[u8; 32],
    generation_uuid: &[u8; 16],
    key_id: &[u8; 32],
    device_slot_id: u16,
    monotonic_counter: u32,
    tainted: bool,
) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(auth_key).expect("32-byte HMAC key is valid");
    mac.update(RECORD_MAC_DOMAIN);
    mac.update(generation_uuid);
    mac.update(key_id);
    mac.update(&device_slot_id.to_be_bytes());
    mac.update(&monotonic_counter.to_be_bytes());
    mac.update(&[u8::from(tainted)]);
    mac.finalize().into_bytes().into()
}

fn compute_header_mac(
    auth_key: &[u8; 32],
    generation_uuid: &[u8; 16],
    device_slot_id: u16,
    records: &BTreeMap<String, PersistedKeyRecord>,
) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(auth_key).expect("32-byte HMAC key is valid");
    mac.update(HEADER_MAC_DOMAIN);
    mac.update(generation_uuid);
    mac.update(&device_slot_id.to_be_bytes());
    mac.update(&(records.len() as u64).to_be_bytes());
    for (k, v) in records {
        mac.update(k.as_bytes());
        mac.update(v.state_mac_hex.as_bytes());
    }
    mac.finalize().into_bytes().into()
}

fn decode_16_hex(s: &str) -> Result<[u8; 16], ()> {
    let v = hex::decode(s).map_err(|_| ())?;
    v.try_into().map_err(|_| ())
}

fn decode_32_hex(s: &str) -> Result<[u8; 32], ()> {
    let v = hex::decode(s).map_err(|_| ())?;
    v.try_into().map_err(|_| ())
}

fn acquire_advisory_lockfile(state_path: &Path) -> Result<File, AgileWalletError> {
    let mut lock_os = state_path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    if let Some(parent) = lock_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| AgileWalletError::CounterPersistenceFailure(e.to_string()))?;
        }
    }
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|e| AgileWalletError::CounterPersistenceFailure(e.to_string()))
}

fn write_atomic_synced(
    state_path: &Path,
    payload: &PersistedStoreFile,
) -> Result<(), AgileWalletError> {
    if let Some(parent) = state_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| AgileWalletError::CounterPersistenceFailure(e.to_string()))?;
        }
    }

    let bytes = serde_json::to_vec_pretty(payload)
        .map_err(|e| AgileWalletError::CounterPersistenceFailure(e.to_string()))?;

    let mut tmp_os = state_path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);

    {
        let mut tmp_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| AgileWalletError::CounterPersistenceFailure(e.to_string()))?;
        tmp_file
            .write_all(&bytes)
            .map_err(|e| AgileWalletError::CounterPersistenceFailure(e.to_string()))?;
        tmp_file
            .sync_all()
            .map_err(|e| AgileWalletError::CounterPersistenceFailure(e.to_string()))?;
    }

    fs::rename(&tmp_path, state_path)
        .map_err(|e| AgileWalletError::CounterPersistenceFailure(e.to_string()))?;

    sync_parent_dir(state_path)?;
    Ok(())
}

#[cfg(unix)]
fn sync_parent_dir(state_path: &Path) -> Result<(), AgileWalletError> {
    let parent = match state_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let dir_file = File::open(parent)
        .map_err(|e| AgileWalletError::CounterPersistenceFailure(e.to_string()))?;
    dir_file
        .sync_all()
        .map_err(|e| AgileWalletError::CounterPersistenceFailure(e.to_string()))
}

#[cfg(not(unix))]
fn sync_parent_dir(_state_path: &Path) -> Result<(), AgileWalletError> {
    Ok(())
}

/// Test-only mock stateful `0xc4` hash signer exercising `CounterLease` capability locking.
///
/// Represents the deferred `SHRIMPS` (`0xc4`, `alg_tag = 0x11`) compact stateful path.
/// It structurally requires a valid [`CounterLease`] by value and fails closed without one.
#[cfg(any(test, feature = "test-mock-stateful"))]
#[derive(Debug, Clone, Copy)]
pub struct MockStatefulSigner {
    expected_key_id: [u8; 32],
}

#[cfg(any(test, feature = "test-mock-stateful"))]
impl MockStatefulSigner {
    /// P2MR `leaf_version` (`0xc4`).
    pub const SUITE_ID: u8 = 0xc4;
    /// Reserved `SHRIMPS` algorithm tag (`0x11`, Spec 01 §2).
    pub const ALG_TAG: u8 = 0x11;
    /// Simulated compact stateful signature size (`2,564 B`, Spec 01 §2).
    pub const MOCK_SIG_LEN: usize = 64;

    /// Binds a mock stateful signer to `expected_key_id` (e.g. `pk_commitment`).
    #[must_use]
    pub const fn new(expected_key_id: [u8; 32]) -> Self {
        Self { expected_key_id }
    }

    /// Consumes `lease` by value and produces deterministic mock stateful signature bytes.
    ///
    /// Fails closed if `lease.key_id()` does not match `self.expected_key_id` in constant time.
    pub fn sign_with_lease(
        &self,
        sk: &agile_primitives::SecretKeyBytes,
        sighash: &[u8; 32],
        lease: CounterLease,
    ) -> Result<Vec<u8>, AgileWalletError> {
        if !bool::from(lease.key_id().ct_eq(&self.expected_key_id)) {
            return Err(AgileWalletError::CounterRollbackDetected);
        }
        let params = lease.to_stateful_params();
        let mut mac =
            HmacSha256::new_from_slice(sk.as_bytes()).expect("HMAC accepts arbitrary key size");
        mac.update(b"BitAgile-MockStatefulSig-v1");
        mac.update(&self.expected_key_id);
        mac.update(&params.device_slot_id.to_be_bytes());
        mac.update(&params.monotonic_counter.to_be_bytes());
        mac.update(sighash);
        let tag: [u8; 32] = mac.finalize().into_bytes().into();

        let mut sig = Vec::with_capacity(Self::MOCK_SIG_LEN);
        sig.extend_from_slice(b"MOCK-SHRIMPS-v01"); // 16 bytes
        sig.extend_from_slice(&params.device_slot_id.to_be_bytes()); // 2 bytes
        sig.extend_from_slice(&params.monotonic_counter.to_be_bytes()); // 4 bytes
        sig.extend_from_slice(&[0u8; 10]); // pad header to 32 bytes
        sig.extend_from_slice(&tag); // 32 bytes -> 64 bytes total
        Ok(sig)
    }
}
