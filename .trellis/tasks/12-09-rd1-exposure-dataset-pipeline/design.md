# Design: exposure dataset pipeline (binding)

## 1. Layout

```text
tools/
├── Cargo.toml                 # [workspace] members = ["exposure-core", "exposure-scanner", "exposure-pipeline"]
├── exposure-core/             # lib: ExposureClass, RiskTier, OutputType, classify(); no I/O
├── exposure-scanner/          # Track M CLI (now depends on exposure-core; its own [workspace] table removed)
└── exposure-pipeline/
    └── src/
        ├── main.rs            # CLI: run --height H --workdir DIR --out data/exposure/
        ├── snapshot.rs        # dumptxoutset invocation + snapshot parsing
        ├── spkset.rs          # distinct scriptPubKey membership set
        ├── history.rs         # spend-history pass over blocks 0..H
        ├── aggregate.rs       # bucketing and totals
        └── dataset.rs         # schema types, deterministic serialization, sha256 sidecar
data/exposure/
├── METHODOLOGY.md
├── schema/dataset.v1.schema.json
└── <height>-<blockhash12>.json (+ .sha256, .meta.json)
```

Update the root `Cargo.toml` exclusion (s1a) so that `tools` stays excluded; it already is.

## 2. Stages

1. **Snapshot**
   - Call Bitcoin Core's `dumptxoutset` to write the UTXO set as of height H into the work directory.
   - Check the installed Core version's RPC help for the exact options for dumping at a past height (`rollback`). If the version can only dump `latest`, record that, and set H to the tip at dump time.
   - Parse the snapshot format of that Core version. The coin serialization, including compressed script types 0–5 (P2PKH, P2SH, P2PK compressed and uncompressed), is defined in Bitcoin Core's source.
   - Pin and document the Core version this parser supports. Reject unknown snapshot versions.
2. **Distinct scriptPubKey set.** For every UTXO, compute `k = first 16 bytes of SHA256(scriptPubKey)` and insert it into a hash set.
   - The collision probability at about 2×10^8 entries is negligible (~10^-22). State this in the methodology.
   - If memory exceeds the R8 target, use an on-disk sorted file with binary search instead. Document whichever you choose.
3. **Spend-history pass.**
   - For heights 0..H, fetch blocks with `getblock <hash> 3` (verbosity 3 includes prevout scriptPubKeys). This requires an **unpruned** node; txindex is not needed.
   - For each non-coinbase input, compute `k` of the prevout scriptPubKey. If `k` is in the set, mark it `ever_spent`.
   - Parallelize across height ranges with bounded concurrency, configurable and defaulting to 4.
   - Checkpoint progress to the work directory so an interrupted run can resume.
4. **Classify.** For each UTXO, call `exposure_core::classify(output_type, ever_spent(k))` using the Track M rules: P2PK, P2TR, reused hash-type, revealed script, hash-protected, P2MR, and so on.
5. **Aggregate** into these buckets:
   - `by_class`, `by_tier`, `by_output_type`;
   - `by_creation_year`, using the UTC year of the block that created the coin;
   - `satoshi_era_p2pk`: P2PK outputs created at height ≤ 54,316. That height is where the publicly documented "Patoshi" mining pattern ends (around May 2010); it is **not** the end of 2010. Present it in the methodology as a convention that is commonly cited, and cite the source. Make clear it is not a claim about who owns the coins. Keep the threshold configurable.
6. **Emit.**
   - Serialize deterministically: sorted keys, integers in sats, no floats. Shares are given as integer basis points, or as a numerator and denominator.
   - Write the `.sha256` file and the `.meta.json` sidecar (generation time, runtime, peak RSS).
   - Update `data/exposure/index.json`, the list of datasets ordered by height.

## 3. Validation (R4)

After stage 5:
- `Σ sats == gettxoutsetinfo(hash_type="none").total_amount`, converted to sats exactly;
- `Σ outputs == txouts`;
- the snapshot base hash equals `getblockhash(H)`.

Call `gettxoutsetinfo` at the same height. Use `hash_or_height` if the version supports it; if not, call it immediately after the dump at the tip and record the height. Any mismatch aborts the run with a non-zero exit code and writes no dataset.

## 4. Dataset schema v1 (D2 depends on this; changing it requires bumping the version)

```json
{
  "schema_version": 1,
  "methodology_version": 1,
  "chain": "main",
  "block": { "height": 0, "hash": "hex", "time": 0 },
  "source": { "bitcoin_core_version": "string", "pipeline_commit": "hex" },
  "totals": { "sats": 0, "outputs": 0 },
  "by_tier":  { "T1": {"sats":0,"outputs":0}, "T2": {...}, "T3": {...} },
  "by_class": { "P2PK_EXPOSED": {"sats":0,"outputs":0}, "P2TR_KEYPATH_EXPOSED": {...}, "REUSED_HASH_EXPOSED": {...}, "SCRIPT_REVEALED": {...}, "HASH_PROTECTED": {...}, "P2MR": {...}, "OTHER": {...} },
  "by_output_type": { "p2pk": {...}, "p2pkh": {...}, "p2sh": {...}, "p2wpkh": {...}, "p2wsh": {...}, "p2tr": {...}, "witness_v2": {...}, "nonstandard": {...}, "op_return": {...} },
  "by_creation_year": { "2009": { "T1": {...}, "T2": {...} }, "...": {} },
  "satoshi_era_p2pk": { "sats": 0, "outputs": 0, "height_threshold": 54316 },
  "exposed_share_bp": { "numerator_sats": 0, "denominator_sats": 0, "basis_points": 0 }
}
```

- `exposed_share_bp` uses T1 sats divided by total sats. Basis points are rounded half-to-even (integer arithmetic).
- `OTHER` and `nonstandard` hold anything that doesn't fit the defined classes or types. They are reported so that the totals reconcile.
- Write a JSON Schema file at `data/exposure/schema/dataset.v1.schema.json`, plus a test that validates the emitted datasets against it.
