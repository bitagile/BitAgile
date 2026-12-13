#!/usr/bin/env python3
"""Cross-platform consensus parity verifier and Spec 02 §4 VCU calibration runner.

Enforces:
- Spec 04 §3.2 rule 4: Platform-independent integer-only verification — verifies that
  all Merkle roots, Bech32m addresses, txids, wtxids, SegWit weights (`WU`/`vB`),
  consumed `VCU` counts, `S1` drain enforcement flags, and `80,000 VCU` block-cap
  rejections match bit-for-bit across `x86_64` Linux and `aarch64` macOS.
- Spec 04 §3.2 rule 6: Records exact `git_commit` and `libbitagile_verify.a` SHA-256.
- Spec 02 §4: Measures single-core verification timings per suite (`0xc0`, `0xc2`, `0xc4`)
  and computes empirical `VCU` floors under `1 VCU = 5 µs = 5,000 ns` (`ceil(ns / 5000)`),
  surfacing baseline `x86_64` vs `aarch64` calibration tables for `SLH-DSA-SHA2-128s`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
VCU_UNIT_NS = 5_000  # Spec 02 §4: 1 VCU = 5 µs = 5,000 ns
USABLE_BLOCK_WU = 3_999_000  # 4,000,000 WU minus 1,000 WU header/coinbase allowance
MAX_BLOCK_VCU = 80_000

EPOCH_WEIGHT_BY_SUITE = {
    "0xc0": 465,
    "0xc8": 4220,
    "0xca": 8374,
    "0xc2": 4220,
    "0xc4": 8374,
}

FORBIDDEN_SECRET_TOKENS = (
    "abandon",
    "mnemonic",
    "secret_key",
    "private_key",
    "master_seed",
    "bip39_seed",
    "xprv",
    "tprv",
)


def ceil_div(num: int, den: int) -> int:
    """Exact integer ceiling division without floating-point rounding."""
    if den <= 0:
        raise ValueError("denominator must be positive")
    return (num + den - 1) // den


def detect_cpu_model() -> str:
    """Best-effort CPU model detection across Linux (/proc/cpuinfo) and macOS (sysctl)."""
    sys_name = platform.system()
    if sys_name == "Darwin":
        try:
            proc = subprocess.run(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                check=True,
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.stdout.strip():
                return proc.stdout.strip()
        except Exception:
            pass
    elif sys_name == "Linux":
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.is_file():
            for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.lower().startswith("model name") and ":" in line:
                    return line.split(":", 1)[1].strip()
    return f"{platform.machine()} ({platform.processor() or 'generic'})"


def default_platform_id() -> str:
    arch = platform.machine().lower()
    if arch in ("arm64", "aarch64"):
        norm_arch = "aarch64"
    elif arch in ("x86_64", "amd64"):
        norm_arch = "x86_64"
    else:
        norm_arch = arch
    os_tag = platform.system().lower()
    return f"{norm_arch}-{os_tag}"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def current_git_commit() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    return proc.stdout.strip()


def ensure_release_artifacts(target_dir: Path) -> tuple[Path, Path]:
    """Ensure `bitagile-demo-cli` and `libbitagile_verify.a` exist in `target_dir/release`."""
    cli_name = "bitagile-demo-cli.exe" if platform.system() == "Windows" else "bitagile-demo-cli"
    cli_bin = target_dir / "release" / cli_name
    ffi_lib = target_dir / "release" / "libbitagile_verify.a"

    if not cli_bin.is_file() or not ffi_lib.is_file():
        cmd = [
            "cargo",
            "build",
            "--release",
            "--offline",
            "-p",
            "bitagile-ffi",
            "-p",
            "agile-p2mr-wallet",
            "--features",
            "agile-p2mr-wallet/test-mock-stateful",
        ]
        subprocess.run(cmd, cwd=REPO_ROOT, check=True)

    if not cli_bin.is_file() or not ffi_lib.is_file():
        raise FileNotFoundError(
            f"missing release binaries: {cli_bin} or {ffi_lib}"
        )
    return cli_bin, ffi_lib


def run_cli_json(cli_bin: Path, args: List[str]) -> Dict[str, Any]:
    proc = subprocess.run(
        [str(cli_bin), *args],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
        timeout=120,
    )
    return json.loads(proc.stdout)


def collect_consensus_digest_matrix(cli_bin: Path) -> List[Dict[str, Any]]:
    """Run deterministic 4-epoch + negative VCU boundary checks across both leaf profiles."""
    records: List[Dict[str, Any]] = []
    for profile in ("default", "legacy_v030"):
        epoch_specs = [
            ("epoch1_s0_classical", ["sign-spend", "--leaf-profile", profile, "--classical", "S0", "--lattice", "S0", "--hash", "S0", "--dest-kind", "p2mr"]),
            ("epoch2_s1_drain", ["sign-spend", "--leaf-profile", profile, "--classical", "S1", "--lattice", "S0", "--hash", "S0", "--force-suite", "0xc0", "--dest-kind", "self-healing-p2mr", "--include-op-return"]),
            ("epoch3_s2_lattice", ["sign-spend", "--leaf-profile", profile, "--classical", "S2", "--lattice", "S0", "--hash", "S0", "--dest-kind", "p2mr"]),
            ("epoch4_s2_hash", ["sign-spend", "--leaf-profile", profile, "--classical", "S2", "--lattice", "S2", "--hash", "S0", "--dest-kind", "p2mr"]),
            ("neg_s1_to_p2wpkh", ["verify-tx", "--leaf-profile", profile, "--classical", "S1", "--lattice", "S0", "--hash", "S0", "--force-suite", "0xc0", "--dest-kind", "p2wpkh"]),
            ("neg_s2_disabled_0xc0", ["verify-tx", "--leaf-profile", profile, "--classical", "S2", "--lattice", "S0", "--hash", "S0", "--force-suite", "0xc0"]),
            ("neg_block_vcu_80040", ["verify-tx", "--leaf-profile", profile, "--classical", "S2", "--lattice", "S2", "--hash", "S0", "--repeat-inputs", "1334"]),
        ]
        for label, cli_args in epoch_specs:
            res = run_cli_json(cli_bin, cli_args)
            records.append(
                {
                    "case_key": f"{profile}:{label}",
                    "leaf_profile": res["leaf_profile"],
                    "ok": res["ok"],
                    "consensus_status": res["consensus_status"],
                    "receive_address": res["receive_address"],
                    "merkle_root_hex": res["merkle_root_hex"],
                    "selected_suite_hex": res["selected_suite_hex"],
                    "selected_alg_tag_hex": res["selected_alg_tag_hex"],
                    "s1_drain_enforced": res["s1_drain_enforced"],
                    "input_count": res["input_count"],
                    "tx_weight_wu": res["tx_weight_wu"],
                    "tx_vbytes": res["tx_vbytes"],
                    "vcu_per_input": res["vcu_per_input"],
                    "total_vcu": res["total_vcu"],
                    "txid": res["txid"],
                    "wtxid": res["wtxid"],
                    "raw_tx_hex_sha256": res["raw_tx_hex_sha256"],
                }
            )
    return records


def compute_vcu_calibration_rows(bench_suites: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Compute Spec 02 §4 integer VCU calibration metrics (`1 VCU = 5,000 ns`)."""
    rows: List[Dict[str, Any]] = []
    for item in bench_suites:
        suite_hex = item["suite_id_hex"]
        tx_wu = EPOCH_WEIGHT_BY_SUITE[suite_hex]
        max_txs_wu = USABLE_BLOCK_WU // tx_wu
        assigned_vcu = int(item["vcu_cost"])
        max_txs_assigned_vcu = MAX_BLOCK_VCU // assigned_vcu

        med_ns = int(item["median_ns"])
        p95_ns = int(item["p95_ns"])
        max_ns = int(item["max_ns"])

        vcu_floor_median = ceil_div(med_ns, VCU_UNIT_NS)
        vcu_floor_p95 = ceil_div(p95_ns, VCU_UNIT_NS)
        vcu_floor_max = ceil_div(max_ns, VCU_UNIT_NS)

        # Total single-core verification time (in microseconds) if a 4 MWU block is
        # saturated with single-input transactions of this suite:
        full_wu_block_p95_us = ceil_div(max_txs_wu * p95_ns, 1_000)

        rows.append(
            {
                "suite_id_hex": suite_hex,
                "alg_tag_hex": item["alg_tag_hex"],
                "suite_name": item["suite_name"],
                "iterations": int(item["iterations"]),
                "assigned_vcu_v030": assigned_vcu,
                "min_ns": int(item["min_ns"]),
                "median_ns": med_ns,
                "p95_ns": p95_ns,
                "max_ns": max_ns,
                "implied_vcu_floor_median": vcu_floor_median,
                "implied_vcu_floor_p95": vcu_floor_p95,
                "implied_vcu_floor_max": vcu_floor_max,
                "needs_vcu_recalibration_at_p95": vcu_floor_p95 > assigned_vcu,
                "max_txs_per_block_by_4mwu": max_txs_wu,
                "max_txs_per_block_by_assigned_vcu": max_txs_assigned_vcu,
                "full_4mwu_block_single_core_p95_us": full_wu_block_p95_us,
                "within_400ms_block_target_under_4mwu": full_wu_block_p95_us <= 400_000,
            }
        )
    return rows


def assert_zero_secret_material(serialized_text: str) -> None:
    lower = serialized_text.lower()
    for tok in FORBIDDEN_SECRET_TOKENS:
        if tok in lower:
            raise ValueError(f"forbidden secret material token '{tok}' detected in output")


def format_capture_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"## BitAgile Platform Consensus & VCU Report (`{report['platform_id']}`)",
        "",
        f"- **CPU**: `{report['cpu_model']}` (`{report['os_arch']}`)",
        f"- **Git Commit**: `{report['git_commit']}`",
        f"- **`libbitagile_verify.a` SHA-256**: `{report['libbitagile_verify_sha256']}`",
        f"- **Consensus Digest Cases Verified**: `{len(report['consensus_matrix'])}`",
        "",
        "| Suite | Assigned `VCU` | Median (µs) | p95 (µs) | Implied `VCU` (`ceil(p95/5µs)`) | Full `4M WU` Block p95 (ms) |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in report["vcu_calibration"]:
        med_us = f"{r['median_ns'] / 1000.0:.2f}"
        p95_us = f"{r['p95_ns'] / 1000.0:.2f}"
        blk_ms = f"{r['full_4mwu_block_single_core_p95_us'] / 1000.0:.2f}"
        flag = " *(recalibrate)*" if r["needs_vcu_recalibration_at_p95"] else ""
        lines.append(
            f"| `{r['suite_id_hex']}` `{r['suite_name']}` | `{r['assigned_vcu_v030']}` | "
            f"`{med_us}` | `{p95_us}` | `{r['implied_vcu_floor_p95']}`{flag} | `{blk_ms} ms` |"
        )
    lines.append("")
    return "\n".join(lines)


def run_capture(
    platform_id: str,
    iterations: int,
    target_dir: Path,
    output_path: Path,
    markdown_path: Optional[Path],
) -> Dict[str, Any]:
    cli_bin, ffi_lib = ensure_release_artifacts(target_dir)
    consensus_matrix = collect_consensus_digest_matrix(cli_bin)

    # Sanity-check expected deterministic VCU values right away:
    expected_status = {
        "epoch1_s0_classical": (True, "OK", 10),
        "epoch2_s1_drain": (True, "OK", 10),
        "epoch3_s2_lattice": (True, "OK", 15),
        "epoch4_s2_hash": (True, "OK", 60),
        "neg_s1_to_p2wpkh": (False, "InvalidS1DrainOutput", None),
        "neg_s2_disabled_0xc0": (False, "SuiteDisabled", 0),
        "neg_block_vcu_80040": (False, "VcuBudgetExceeded", 80040),
    }
    for row in consensus_matrix:
        _, suffix = row["case_key"].split(":", 1)
        exp_ok, exp_st, exp_vcu = expected_status[suffix]
        if (row["ok"], row["consensus_status"]) != (exp_ok, exp_st) or (
            exp_vcu is not None and row["total_vcu"] != exp_vcu
        ):
            raise AssertionError(
                f"unexpected consensus result for {row['case_key']}: {row}"
            )

    bench_raw = run_cli_json(cli_bin, ["bench-verify", "--iterations", str(iterations)])
    calibration = compute_vcu_calibration_rows(bench_raw["suites"])

    report = {
        "schema_version": 1,
        "spec_version": "0.3.1",
        "platform_id": platform_id,
        "os_arch": f"{platform.system()}-{platform.machine()}",
        "cpu_model": detect_cpu_model(),
        "git_commit": current_git_commit(),
        "libbitagile_verify_sha256": sha256_file(ffi_lib),
        "consensus_matrix": consensus_matrix,
        "vcu_calibration": calibration,
    }

    json_text = json.dumps(report, indent=2) + "\n"
    assert_zero_secret_material(json_text)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json_text, encoding="utf-8")

    if markdown_path is not None:
        md_text = format_capture_markdown(report)
        assert_zero_secret_material(md_text)
        markdown_path.parent.mkdir(parents=True, exist_ok=True)
        markdown_path.write_text(md_text, encoding="utf-8")

    return report


def compare_platform_reports(reports: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Verify 100% consensus field identity across platforms and merge VCU floors."""
    if len(reports) < 2:
        raise ValueError("compare requires at least 2 platform reports")

    baseline = reports[0]
    base_by_key = {r["case_key"]: r for r in baseline["consensus_matrix"]}
    consensus_fields = (
        "leaf_profile",
        "ok",
        "consensus_status",
        "receive_address",
        "merkle_root_hex",
        "selected_suite_hex",
        "selected_alg_tag_hex",
        "s1_drain_enforced",
        "input_count",
        "tx_weight_wu",
        "tx_vbytes",
        "vcu_per_input",
        "total_vcu",
        "txid",
        "wtxid",
        "raw_tx_hex_sha256",
    )

    for other in reports[1:]:
        other_by_key = {r["case_key"]: r for r in other["consensus_matrix"]}
        if set(base_by_key.keys()) != set(other_by_key.keys()):
            raise AssertionError(
                f"case_key set mismatch between {baseline['platform_id']} and {other['platform_id']}"
            )
        for key, base_row in base_by_key.items():
            other_row = other_by_key[key]
            for field in consensus_fields:
                if base_row[field] != other_row[field]:
                    raise AssertionError(
                        f"CONSENSUS DIVERGENCE on {key}.{field}: "
                        f"{baseline['platform_id']}={base_row[field]!r} vs "
                        f"{other['platform_id']}={other_row[field]!r}"
                    )

    suite_order = ["0xc0", "0xc8", "0xca"]
    merged_calibration: List[Dict[str, Any]] = []
    for suite_hex in suite_order:
        per_platform = {}
        assigned_vcu = 0
        suite_name = ""
        alg_tag_hex = ""
        max_p95_vcu = 0
        max_4mwu_block_us = 0
        for rep in reports:
            match = next(r for r in rep["vcu_calibration"] if r["suite_id_hex"] == suite_hex)
            assigned_vcu = int(match["assigned_vcu_v030"])
            suite_name = match["suite_name"]
            alg_tag_hex = match["alg_tag_hex"]
            max_p95_vcu = max(max_p95_vcu, int(match["implied_vcu_floor_p95"]))
            max_4mwu_block_us = max(
                max_4mwu_block_us, int(match["full_4mwu_block_single_core_p95_us"])
            )
            per_platform[rep["platform_id"]] = {
                "cpu_model": rep["cpu_model"],
                "median_ns": match["median_ns"],
                "p95_ns": match["p95_ns"],
                "implied_vcu_floor_p95": match["implied_vcu_floor_p95"],
                "full_4mwu_block_single_core_p95_us": match[
                    "full_4mwu_block_single_core_p95_us"
                ],
            }

        merged_calibration.append(
            {
                "suite_id_hex": suite_hex,
                "alg_tag_hex": alg_tag_hex,
                "suite_name": suite_name,
                "assigned_vcu_v030": assigned_vcu,
                "recommended_vcu_floor_across_platforms": max(assigned_vcu, max_p95_vcu),
                "max_observed_p95_vcu_floor": max_p95_vcu,
                "recalibration_required": max_p95_vcu > assigned_vcu,
                "worst_full_4mwu_block_single_core_p95_us": max_4mwu_block_us,
                "platforms": per_platform,
            }
        )

    return {
        "schema_version": 1,
        "consensus_parity": "PASS",
        "verified_cases_per_platform": len(base_by_key),
        "platforms_compared": [
            {
                "platform_id": r["platform_id"],
                "cpu_model": r["cpu_model"],
                "git_commit": r["git_commit"],
                "libbitagile_verify_sha256": r["libbitagile_verify_sha256"],
            }
            for r in reports
        ],
        "cross_platform_vcu_calibration": merged_calibration,
    }


def format_comparison_markdown(summary: Dict[str, Any]) -> str:
    plat_ids = [p["platform_id"] for p in summary["platforms_compared"]]
    lines = [
        "## Cross-Platform Consensus Parity & Spec 02 §4 VCU Calibration Summary",
        "",
        f"- **Consensus Parity (`Spec 04 §3.2 rule 4`)**: **`{summary['consensus_parity']}`** "
        f"(`{summary['verified_cases_per_platform']}` deterministic cases bit-identical across `{', '.join(plat_ids)}`)",
        "",
        "### Platform Artifact Hashes (`Spec 04 §3.2 rule 6`)",
        "",
        "| Platform | CPU Model | Git Commit | `libbitagile_verify.a` SHA-256 |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for p in summary["platforms_compared"]:
        lines.append(
            f"| `{p['platform_id']}` | `{p['cpu_model']}` | `{p['git_commit'][:12]}` | `{p['libbitagile_verify_sha256']}` |"
        )

    lines.extend(
        [
            "",
            "### Empirical VCU Calibration (`1 VCU = 5 µs`, `80,000 VCU = 400 ms` Target)",
            "",
            "| Suite | Spec v0.3.1 `VCU` | Max Observed p95 `VCU` Floor | Recommended `VCU` (`>= ceil(p95/5µs)`) | Worst Full `4M WU` Block p95 |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for row in summary["cross_platform_vcu_calibration"]:
        worst_ms = f"{row['worst_full_4mwu_block_single_core_p95_us'] / 1000.0:.2f} ms"
        tag = " *(recalibrate)*" if row["recalibration_required"] else ""
        lines.append(
            f"| `{row['suite_id_hex']}` `{row['suite_name']}` | `{row['assigned_vcu_v030']}` | "
            f"`{row['max_observed_p95_vcu_floor']}` | "
            f"**`{row['recommended_vcu_floor_across_platforms']}`**{tag} | `{worst_ms}` |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Capture or compare cross-platform BitAgile VCU & consensus parity reports."
    )
    sub = parser.add_subparsers(dest="subcmd", required=True)

    cap = sub.add_parser("capture", help="Capture single-platform consensus digests & VCU timings.")
    cap.add_argument("--platform-id", default=default_platform_id())
    cap.add_argument("--iterations", type=int, default=100)
    cap.add_argument("--target-dir", default=str(REPO_ROOT / "target"))
    cap.add_argument("--output", required=True, help="Output JSON path.")
    cap.add_argument("--markdown-output", default=None, help="Optional Markdown summary path.")

    cmp_p = sub.add_parser("compare", help="Compare 2+ platform JSON reports for consensus parity.")
    cmp_p.add_argument("--reports", nargs="+", required=True, help="Paths to platform JSON reports.")
    cmp_p.add_argument("--output", required=True, help="Output comparison JSON path.")
    cmp_p.add_argument("--markdown-output", default=None, help="Optional Markdown summary path.")

    args = parser.parse_args()
    if args.subcmd == "capture":
        run_capture(
            platform_id=args.platform_id,
            iterations=args.iterations,
            target_dir=Path(args.target_dir),
            output_path=Path(args.output),
            markdown_path=Path(args.markdown_output) if args.markdown_output else None,
        )
        return 0

    loaded = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.reports]
    summary = compare_platform_reports(loaded)
    json_out = json.dumps(summary, indent=2) + "\n"
    assert_zero_secret_material(json_out)
    out_p = Path(args.output)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json_out, encoding="utf-8")

    if args.markdown_output:
        md_out = format_comparison_markdown(summary)
        assert_zero_secret_material(md_out)
        md_p = Path(args.markdown_output)
        md_p.parent.mkdir(parents=True, exist_ok=True)
        md_p.write_text(md_out, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
