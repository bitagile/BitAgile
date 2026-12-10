#!/usr/bin/env python3
"""Generate human-readable Markdown summary tables from results/results.csv."""

import csv
import pathlib
import re
import sys

MLDSA44_NATIVE_WITNESS_BYTES = 3732  # 1,312 B pubkey + 2,420 B signature (Spec 04 / P1a PRD R6)
MAX_STARK_PROOF_BYTES = 65536        # 64 KiB cap (Spec 03 §2.1)
SPEC_VERIFY_MS_TARGET = 4.0          # <= 4 ms (800 VCU)
SPEC_RSS_MIB_TARGET = 4.0            # <= 4 MiB verifier memory
SPEC_LAPTOP_PROVE_S_TARGET = 600.0   # <= 10 min on consumer laptop


def extract_device(row: dict) -> str:
    accel = row.get("accelerators", "")
    m = re.search(r"device=([^;,\s]+)", accel)
    if m:
        return m.group(1).lower()
    notes = row.get("notes", "")
    m = re.search(r"prover_device=([^;,\s]+)", notes)
    if m:
        return m.group(1).lower()
    if "cpu-only" in notes:
        return "cpu"
    variant = row.get("variant", "")
    for dev in ("cuda", "metal"):
        if variant.endswith(f"_{dev}"):
            return dev
    return "cpu"


def extract_note_kv(notes: str, key: str, default: str = "") -> str:
    m = re.search(rf"{re.escape(key)}=([^;,\s]+)", notes)
    return m.group(1) if m else default


def main() -> None:
    spike_dir = pathlib.Path(__file__).resolve().parent
    csv_path = spike_dir / "results" / "results.csv"
    md_path = spike_dir / "results" / "results.md"

    if not csv_path.exists():
        print(f"Missing {csv_path}", file=sys.stderr)
        sys.exit(1)

    with csv_path.open("r", newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    lines = [
        "# Phase 1 STARK Feasibility Spike — Measured Results",
        "",
        "Generated automatically from `results/results.csv` by `gen_report.py`.",
        "- `verifier_peak_rss_mib` reports **net** verifier peak RSS above the `noop` baseline (`raw_peak_rss_mib - verifier_baseline_rss_mib`); raw RSS is also logged in `notes`.",
        "- Rows from different prover devices (`cpu`, `cuda`, `metal`) are kept strictly separate with their exact hardware/GPU model recorded.",
        "- Spec 03 / Spec 02 reference targets: `MAX_STARK_PROOF_BYTES = 65,536 B`, verify time `<= 4.0 ms`, verifier memory `<= 4.0 MiB`, Seed-Lifting laptop prove `<= 600 s` (10 min).",
        "",
    ]

    zkvm_rows = [r for r in rows if r["bench_id"] in ("A", "B", "C")]
    if zkvm_rows:
        lines.extend([
            "## 1. RISC Zero zkVM Benchmarks (`A`: 1x ML-DSA-44, `B`: 16x ML-DSA-44, `C`: Seed-Lifting)",
            "",
            "| Bench | Variant | Device | Hardware / GPU | Kind | Accel | Items | Total Cycles | Prove (s) | Verify (ms) | Proof+Journal (B) | Journal (B) | Net Verifier RSS (MiB) | Baseline RSS (MiB) | Hash | Claimed Sec (bits) |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- |",
        ])
        for r in zkvm_rows:
            dev = extract_device(r)
            cyc = f"{int(r['cycles_or_rows']):,}" if r["cycles_or_rows"].isdigit() else r["cycles_or_rows"]
            prove_s = f"{float(r['prove_s']):.3f}" if r["prove_s"].replace(".", "", 1).isdigit() else r["prove_s"]
            verify_ms = f"{float(r['verify_ms']):.3f}" if r["verify_ms"].replace(".", "", 1).isdigit() else r["verify_ms"]
            pbytes = f"{int(r['proof_bytes']):,}" if r["proof_bytes"].isdigit() else r["proof_bytes"]
            jbytes = f"{int(r['journal_bytes']):,}" if r["journal_bytes"].isdigit() else r["journal_bytes"]
            peak_rss = f"{float(r['verifier_peak_rss_mib']):.2f}" if r["verifier_peak_rss_mib"].replace(".", "", 1).isdigit() else r["verifier_peak_rss_mib"]
            base_rss = f"{float(r['verifier_baseline_rss_mib']):.2f}" if r["verifier_baseline_rss_mib"].replace(".", "", 1).isdigit() else r["verifier_baseline_rss_mib"]
            lines.append(
                f"| `{r['bench_id']}` | `{r['variant']}` | `{dev}` | {r['hardware']} | `{r['proof_kind']}` | `{r['accelerators']}` | "
                f"{r['n_items']} | {cyc} | {prove_s} | "
                f"{verify_ms} | {pbytes} | {jbytes} | "
                f"{peak_rss} | {base_rss} | "
                f"`{r['hash_in_commitments']}` | {r['security_bits_claimed']} |"
            )
        lines.append("")

        b_rows = [r for r in zkvm_rows if r["bench_id"] == "B"]
        if b_rows:
            lines.extend([
                "### Derived Metric for Benchmark B (`n = 16` Cross-Input Aggregation vs. Native `0xc2` ML-DSA-44)",
                "",
                f"Native `0xc2` ML-DSA-44 witness baseline: **{MLDSA44_NATIVE_WITNESS_BYTES:,} B / input** (`1,312 B` pubkey + `2,420 B` signature; `16 x 3,732 B = {16 * MLDSA44_NATIVE_WITNESS_BYTES:,} B` total, excluding script/control block).",
                "",
                "| Variant | Device | Hardware / GPU | Proof Kind | Accelerators | Total `proof_bytes` (B) | Amortized `proof_bytes / 16` (B/input) | Native `0xc2` (B/input) | Delta vs. Native (%) | Fits 64 KiB Cap? |",
                "| :--- | :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | :--- |",
            ])
            for r in b_rows:
                dev = extract_device(r)
                if not r["proof_bytes"].isdigit():
                    lines.append(
                        f"| `{r['variant']}` | `{dev}` | {r['hardware']} | `{r['proof_kind']}` | `{r['accelerators']}` | "
                        f"{r['proof_bytes']} | n/a | {MLDSA44_NATIVE_WITNESS_BYTES:,} | n/a ({r['prove_s']}) | n/a |"
                    )
                    continue
                pb = int(r["proof_bytes"])
                per_in = pb / 16.0
                saving_pct = (1.0 - (per_in / MLDSA44_NATIVE_WITNESS_BYTES)) * 100.0
                sign_str = f"{saving_pct:+.2f}% ({'saved' if saving_pct >= 0 else 'overhead'})"
                fits = "Yes" if pb <= MAX_STARK_PROOF_BYTES else f"No ({pb / MAX_STARK_PROOF_BYTES:.2f}x cap)"
                lines.append(
                    f"| `{r['variant']}` | `{dev}` | {r['hardware']} | `{r['proof_kind']}` | `{r['accelerators']}` | "
                    f"{pb:,} | {per_in:,.1f} | {MLDSA44_NATIVE_WITNESS_BYTES:,} | {sign_str} | {fits} |"
                )
            lines.append("")

        c_rows = [r for r in zkvm_rows if r["bench_id"] == "C"]
        if c_rows:
            lines.extend([
                "### R6 Comparison Table for Benchmark C (Seed-Lifting vs. Prior Art & Spec 02 / Spec 03 Targets)",
                "",
                "Non-standard PBKDF2 iteration variants (`C2-pbkdf-1`, `C2-pbkdf-64`, `C2-pbkdf-512`) are marked `[non-standard]` and measure scaling only (standard BIP-39 requires 2,048 iterations).",
                "",
                "| Benchmark / Reference | Standard? | Device / Hardware | Cycles | Segments | Prove (s) | Verify (ms) | Proof (B) | Net Verifier RSS (MiB) | Fits 64 KiB Cap? | Fits <= 4 ms Verify? |",
                "| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- |",
            ])
            for r in c_rows:
                dev = extract_device(r)
                notes = r.get("notes", "")
                non_std = extract_note_kv(notes, "non_standard", "false") == "true"
                std_label = "[non-standard]" if non_std else "Standard"
                segs = extract_note_kv(notes, "segments", "n/a")
                cyc = f"{int(r['cycles_or_rows']):,}" if r["cycles_or_rows"].isdigit() else r["cycles_or_rows"]
                prove_s = f"{float(r['prove_s']):.3f}" if r["prove_s"].replace(".", "", 1).isdigit() else r["prove_s"]
                verify_ms_raw = r["verify_ms"]
                verify_ms = f"{float(verify_ms_raw):.3f}" if verify_ms_raw.replace(".", "", 1).isdigit() else verify_ms_raw
                pbytes_raw = r["proof_bytes"]
                pbytes = f"{int(pbytes_raw):,}" if pbytes_raw.isdigit() else pbytes_raw
                rss_raw = r["verifier_peak_rss_mib"]
                rss = f"{float(rss_raw):.2f}" if rss_raw.replace(".", "", 1).isdigit() else rss_raw
                fits_cap = (
                    ("Yes" if int(pbytes_raw) <= MAX_STARK_PROOF_BYTES else f"No ({int(pbytes_raw) / MAX_STARK_PROOF_BYTES:.2f}x cap)")
                    if pbytes_raw.isdigit() else "n/a"
                )
                fits_ver = (
                    ("Yes" if float(verify_ms_raw) <= SPEC_VERIFY_MS_TARGET else f"No ({float(verify_ms_raw) / SPEC_VERIFY_MS_TARGET:.2f}x target)")
                    if verify_ms_raw.replace(".", "", 1).isdigit() else "n/a"
                )
                lines.append(
                    f"| `{r['variant']}` | {std_label} | `{dev}` ({r['hardware']}) | {cyc} | {segs} | "
                    f"{prove_s} | {verify_ms} | {pbytes} | {rss} | {fits_cap} | {fits_ver} |"
                )
            lines.extend([
                "| Prior Art: bitcoin-dev RISC Zero PoC (Apr 2026) | Standard (BIP-39/32) | Apple M4 Max (Metal/CPU) | n/a | n/a | ~55 | ~1,800 | ~1,700,000 | n/a | No (~25.9x cap) | No (~450x target) |",
                f"| **Spec 02 / Spec 03 Target** | **Consensus Cap** | **Consumer Laptop / Node** | **n/a** | **n/a** | **<= {SPEC_LAPTOP_PROVE_S_TARGET:.0f}** | **<= {SPEC_VERIFY_MS_TARGET:.1f}** | **<= {MAX_STARK_PROOF_BYTES:,}** | **<= {SPEC_RSS_MIB_TARGET:.1f}** | **Required** | **Required** |",
                "",
            ])

    p3_rows = [r for r in rows if r["bench_id"] == "P3"]
    if p3_rows:
        lines.extend([
            "## 2. Plonky3 Fixed-Shape AIR Probe (`P3`: `KeccakAir` over `KoalaBear`)",
            "",
            "| Variant | Rows | Perms | Hash | FRI Params | Prove (s) | Verify (ms) | Proof (B) | Net Verifier RSS (MiB) | Baseline RSS (MiB) | Conjectured Sec (bits) | Fits 64 KiB Cap? |",
            "| :--- | ---: | ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
        ])
        for r in p3_rows:
            pb = int(r["proof_bytes"])
            fits = "Yes" if pb <= MAX_STARK_PROOF_BYTES else f"No ({pb / MAX_STARK_PROOF_BYTES:.2f}x)"
            lines.append(
                f"| `{r['variant']}` | {int(r['cycles_or_rows']):,} | {r['n_items']} | `{r['hash_in_commitments']}` | "
                f"`{r['fri_params']}` | {float(r['prove_s']):.3f} | {float(r['verify_ms']):.3f} | "
                f"{pb:,} | {float(r['verifier_peak_rss_mib']):.2f} | {float(r['verifier_baseline_rss_mib']):.2f} | "
                f"{r['security_bits_claimed']} | {fits} |"
            )
        lines.append("")

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {md_path} ({len(rows)} CSV rows)")


if __name__ == "__main__":
    main()
