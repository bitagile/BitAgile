import csv
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sim_algo_compromise as sim  # noqa: E402


class TestSimAlgoCompromise(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp_dir = tempfile.TemporaryDirectory()
        cls.out_dir = Path(cls.tmp_dir.name)
        cls.payload = sim.run_rehearsal(
            mode="local-harness",
            out_dir=cls.out_dir,
            iterations=25,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp_dir.cleanup()

    def test_zero_address_change_across_three_breaks_and_both_profiles(self) -> None:
        profiles = self.payload["profiles"]
        self.assertEqual(len(profiles), 2)

        default_prof, compat_prof = profiles[0], profiles[1]
        self.assertEqual(default_prof["leaf_profile"], "default")
        self.assertEqual(compat_prof["leaf_profile"], "legacy_v030")
        self.assertNotEqual(default_prof["receive_address"], compat_prof["receive_address"])

        for prof in (default_prof, compat_prof):
            self.assertTrue(prof["receive_address"].startswith("tb1z"))
            self.assertTrue(prof["zero_address_change"])
            self.assertEqual(prof["funds_recovered_pct"], 100)
            addrs = {row["receive_address"] for row in prof["epochs"]}
            self.assertEqual(addrs, {prof["receive_address"]})

        # Verify suite progression: canonical default (0xc0, 0xc8, 0xca) vs legacy_v030 (0xc0, 0xc2, 0xc4)
        self.assertEqual(
            [r["suite_id"] for r in default_prof["epochs"]],
            ["0xc0", "0xc0", "0xc8", "0xca"],
        )
        self.assertEqual(
            [r["suite_id"] for r in compat_prof["epochs"]],
            ["0xc0", "0xc0", "0xc2", "0xc4"],
        )
        self.assertTrue(default_prof["epochs"][1]["s1_drain_enforced"])
        self.assertTrue(default_prof["epochs"][3]["counter_rollback_recovered"])

    def test_provenance_and_2d_wu_vcu_capacity_math(self) -> None:
        prov = self.payload["provenance"]
        self.assertEqual(len(prov["git_commit"]), 40)
        self.assertEqual(len(prov["libbitagile_verify_sha256"]), 64)
        self.assertEqual(prov["max_block_vcu"], 80_000)

        epochs = self.payload["profiles"][0]["epochs"]
        # 0xc0, 0xc2, and 0xc4 single-input txs are all WU-bound (< 80,000 VCU)
        self.assertEqual(epochs[0]["vcu_cost"], 10)
        self.assertEqual(epochs[2]["vcu_cost"], 15)
        self.assertEqual(epochs[3]["vcu_cost"], 60)
        self.assertEqual(epochs[3]["max_txs_per_block_by_vcu"], 1333)
        self.assertEqual(epochs[3]["binding_bottleneck"], "WU")
        self.assertGreater(epochs[0]["effective_tps_10min_block"], epochs[2]["effective_tps_10min_block"])
        self.assertGreater(epochs[2]["effective_tps_10min_block"], epochs[3]["effective_tps_10min_block"])

    def test_exported_files_exist_and_contain_zero_secret_material(self) -> None:
        md_file = self.out_dir / "sprint4_chaos_benchmark.md"
        csv_file = self.out_dir / "sprint4_chaos_benchmark.csv"
        json_file = self.out_dir / "sprint4_chaos_benchmark.json"

        for f in (md_file, csv_file, json_file):
            self.assertTrue(f.is_file() and f.stat().st_size > 0)
            raw = f.read_text(encoding="utf-8")
            # Ensure demo mnemonic and secret fields never leak into exported reports
            self.assertNotIn("abandon abandon", raw)
            self.assertNotIn("secret_key", raw)

        with csv_file.open("r", encoding="utf-8") as cf:
            rows = list(csv.DictReader(cf))
        self.assertEqual(len(rows), 8)  # 4 epochs x 2 leaf profiles

        parsed_json = json.loads(json_file.read_text(encoding="utf-8"))
        self.assertEqual(parsed_json["schema_version"], 1)


if __name__ == "__main__":
    unittest.main()
