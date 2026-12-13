#!/usr/bin/env python3
"""Unit tests for `scripts/ci_verify_vcu_and_vectors.py`."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from ci_verify_vcu_and_vectors import (  # noqa: E402
    ceil_div,
    compare_platform_reports,
    format_comparison_markdown,
    run_capture,
)


class TestCiVerifyVcuAndVectors(unittest.TestCase):
    def test_live_capture_and_cross_platform_comparison_and_divergence_guard(self) -> None:
        self.assertEqual(ceil_div(5000, 5000), 1)
        self.assertEqual(ceil_div(5001, 5000), 2)
        self.assertEqual(ceil_div(523_958, 5000), 105)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            arm_json = tmp_dir / "aarch64-macos.json"
            arm_md = tmp_dir / "aarch64-macos.md"

            arm_report = run_capture(
                platform_id="aarch64-macos",
                iterations=20,
                target_dir=REPO_ROOT / "target",
                output_path=arm_json,
                markdown_path=arm_md,
            )
            self.assertTrue(arm_json.is_file())
            self.assertTrue(arm_md.is_file())
            self.assertEqual(len(arm_report["consensus_matrix"]), 14)
            self.assertEqual(len(arm_report["libbitagile_verify_sha256"]), 64)

            # Simulate an x86_64-linux runner report with identical consensus outputs
            # and realistic baseline x86_64 SLH-DSA-SHA2-128s p95 latency (780 µs -> 156 VCU):
            x86_report = copy.deepcopy(arm_report)
            x86_report["platform_id"] = "x86_64-linux"
            x86_report["os_arch"] = "Linux-x86_64"
            x86_report["cpu_model"] = "AMD EPYC 7763 64-Core Processor"
            for row in x86_report["vcu_calibration"]:
                if row["suite_id_hex"] == "0xc4":
                    row["median_ns"] = 740_000
                    row["p95_ns"] = 780_000
                    row["implied_vcu_floor_p95"] = ceil_div(780_000, 5_000)  # 156 VCU
                    row["needs_vcu_recalibration_at_p95"] = True
                    row["full_4mwu_block_single_core_p95_us"] = 477 * 780

            summary = compare_platform_reports([x86_report, arm_report])
            self.assertEqual(summary["consensus_parity"], "PASS")
            self.assertEqual(summary["verified_cases_per_platform"], 14)

            slh_row = next(
                r
                for r in summary["cross_platform_vcu_calibration"]
                if r["suite_id_hex"] == "0xc4"
            )
            self.assertGreaterEqual(
                slh_row["recommended_vcu_floor_across_platforms"], 156
            )
            self.assertTrue(slh_row["recalibration_required"])

            md = format_comparison_markdown(summary)
            self.assertIn("`x86_64-linux`", md)
            self.assertIn("`aarch64-macos`", md)
            self.assertNotIn("abandon", md.lower())

            # Mutate a single consensus VCU count on x86_64 -> compare MUST fail!
            diverged = copy.deepcopy(x86_report)
            diverged["consensus_matrix"][0]["total_vcu"] = 11
            with self.assertRaises(AssertionError):
                compare_platform_reports([diverged, arm_report])

            # Mutate a wtxid on x86_64 -> compare MUST fail!
            diverged_tx = copy.deepcopy(x86_report)
            diverged_tx["consensus_matrix"][2]["wtxid"] = "00" * 32
            with self.assertRaises(AssertionError):
                compare_platform_reports([diverged_tx, arm_report])

            # Verify emitted JSON file parses cleanly
            parsed = json.loads(arm_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed["spec_version"], "0.3.0")


if __name__ == "__main__":
    unittest.main()
