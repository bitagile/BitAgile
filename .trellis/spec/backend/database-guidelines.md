# Database & Stateful Counter Guidelines

> Persistence, atomic write-ahead locking, and anti-rollback rules for stateful post-quantum hash counters and wallet policy state.

---

## Overview

BitAgile avoids heavy relational ORMs. However, stateful hash-based backup signatures (`0xc4` `SHRIMPS` / `SHRINCS` compact path) turn wallet counter persistence into a **cryptographic security boundary**: reusing a one-time hash signature index after restoring a stale backup compromises private key security. All persistent state in `crates/agile-p2mr-wallet/src/counter_store.rs` must enforce strict monotonic write-ahead guarantees.

---

## Monotonic Counter Persistence Rules

1. **Write-Ahead `fsync` Before Returning Any Signature**:
   - In `CounterStore::advance_and_lock(key_id, device_slot_id)`, the new counter `c + 1` and updated HMAC integrity tag must be written to a temporary file, flushed with `File::sync_all()`, atomically renamed (`std::fs::rename`) over the active state file, and the parent directory synced **before** `AgileCryptoSuite::sign()` computes or returns the signature bytes in memory.
   - If disk persistence fails (`io::Error`), abort signing immediately and return `Err(AgileError::CounterPersistenceFailure)`.

2. **Device Slot Isolation (`SHRIMPS` Multi-Device Safety)**:
   - Every wallet instance initializes a random persistent `device_slot_id: u16` in `[0, 1023]` stored alongside a 128-bit `generation_uuid`.
   - Never copy `device_slot_id` across devices during mnemonic seed import; importing a seed onto a new device must allocate a fresh `device_slot_id` so independent devices sign from disjoint `SHRIMPS` subtrees without network coordination.

3. **Anti-Rollback & Corruption Fallback**:
   - Store a chained SHA-256 commitment `state_mac = HMAC-SHA256(storage_auth_key, generation_uuid || key_id || device_slot_id || monotonic_counter)` inside every counter record.
   - If checksum verification fails, a stale `generation_uuid` is detected, or the counter file is missing on an already-used key, return `Err(AgileError::CounterRollbackDetected)` on the stateful path and permanently mark that key `StatefulPathTainted`.
   - The `FailoverSelector` must catch `StatefulPathTainted` / `CounterRollbackDetected` and transparently route the spend through the deterministic **stateless fallback path** (`SLH-DSA` / `SHRINCS-Stateless`), ensuring state loss only costs extra fee bytes and never loses or exposes funds.

---

## Concurrency & File Locking

- Acquire an exclusive OS file lock (or in-process `Mutex` + advisory lockfile) around the counter state file for the entire duration of `advance_and_lock`. Concurrent signing against the same `(key_id, device_slot_id)` must serialize strictly; never allow optimistic lock retries to reuse a counter value.

---

## Forbidden Persistence Patterns

- **NEVER** store raw BIP-39 mnemonics, 64-byte master seeds, or derived private keys in plaintext JSON/TOML/SQLite files during normal operation or tests.
- **NEVER** use buffered writes without `sync_all()` + atomic rename for `counter_store`.
- **NEVER** reset or decrement a stateful signature counter in recovery utilities.
