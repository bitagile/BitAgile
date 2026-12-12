from __future__ import annotations

import copy
import html.parser
import json
import re
import tempfile
import unittest
from pathlib import Path

import sys

DASHBOARD_DIR = Path(__file__).resolve().parents[1]
if str(DASHBOARD_DIR) not in sys.path:
    sys.path.insert(0, str(DASHBOARD_DIR))

import build  # noqa: E402


class _DashboardHTMLParser(html.parser.HTMLParser):
    """Parses rendered HTML to verify no-JS tables, CSP meta tag, external URLs, and chart-table pairs."""

    def __init__(self) -> None:
        super().__init__()
        self.csp_contents: list[str] = []
        self.external_asset_refs: list[tuple[str, str, str]] = []
        self.outbound_anchor_hrefs: list[str] = []
        self.table_count = 0
        self.chart_containers = 0
        self.pair_stack: list[dict[str, int]] = []
        self.completed_pairs: list[dict[str, int]] = []
        self.tag_depth_stack: list[str] = []
        self.pair_depths: list[int] = []
        self.text_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        self.tag_depth_stack.append(tag)

        if tag == "meta" and attr_map.get("http-equiv", "").lower() == "content-security-policy":
            self.csp_contents.append(attr_map.get("content", ""))

        for attr_name in ("src", "href"):
            val = attr_map.get(attr_name, "")
            if val.startswith(("http://", "https://")):
                if tag == "a" and attr_name == "href":
                    self.outbound_anchor_hrefs.append(val)
                else:
                    self.external_asset_refs.append((tag, attr_name, val))

        classes = set(attr_map.get("class", "").split())
        if "chart-table-pair" in classes:
            self.pair_stack.append({"charts": 0, "tables": 0})
            self.pair_depths.append(len(self.tag_depth_stack))

        if "data-chart" in attr_map:
            self.chart_containers += 1
            if self.pair_stack:
                self.pair_stack[-1]["charts"] += 1

        if tag == "table":
            self.table_count += 1
            if self.pair_stack:
                self.pair_stack[-1]["tables"] += 1

    def handle_endtag(self, tag: str) -> None:
        if not self.tag_depth_stack:
            return
        current_depth = len(self.tag_depth_stack)
        self.tag_depth_stack.pop()
        if self.pair_depths and self.pair_depths[-1] == current_depth:
            self.pair_depths.pop()
            self.completed_pairs.append(self.pair_stack.pop())

    def handle_data(self, data: str) -> None:
        self.text_chunks.append(data)


def _srgb_luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    r, g, b = (int(h[0:2], 16) / 255.0, int(h[2:4], 16) / 255.0, int(h[4:6], 16) / 255.0)

    def chan(c: float) -> float:
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * chan(r) + 0.7152 * chan(g) + 0.0722 * chan(b)


def contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    l1 = _srgb_luminance(fg_hex)
    l2 = _srgb_luminance(bg_hex)
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


class DashboardBuildTests(unittest.TestCase):
    def test_fixture_validates_against_schema_v1(self) -> None:
        schema = json.loads((DASHBOARD_DIR / "data" / "dataset.v1.schema.json").read_text("utf-8"))
        fixture = json.loads((DASHBOARD_DIR / "data" / "fixture.dataset.v1.json").read_text("utf-8"))
        build.validate_schema(schema, schema, fixture)

        bad = copy.deepcopy(fixture)
        bad["unexpected_field"] = 123
        with self.assertRaises(ValueError):
            build.validate_schema(schema, schema, bad)

    def test_english_build_renders_all_figures_without_js_and_enforces_csp_and_synthetic_banner(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "dist"
            build.build_site(DASHBOARD_DIR / "data", dist, lang="en")

            index_html = (dist / "index.html").read_text("utf-8")
            meth_html = (dist / "methodology.html").read_text("utf-8")

            parser = _DashboardHTMLParser()
            parser.feed(index_html)
            full_text = "".join(parser.text_chunks)

            # 1. Synthetic label on rendered pages
            self.assertIn("SYNTHETIC DATA — NOT REAL", full_text)
            self.assertIn("SYNTHETIC DATA — NOT REAL", meth_html)

            # 2. Pre-rendered headline figures & provenance without JS (R2 & R5)
            self.assertIn("5,000,000.00 BTC (25.00% of supply)", full_text)
            self.assertIn("As of block 900,000", full_text)
            self.assertIn("methodology v1", full_text)
            self.assertIn(
                "0000000000000000000000000000000000000000000000000000000000900000",
                full_text,
            )
            self.assertIn("1,100,000.00 BTC", full_text)  # Satoshi-era P2PK
            self.assertIn("54,316", full_text)

            #Checksum file matches page SHA-256
            sha_txt = (dist / "data" / "fixture.dataset.v1.json.sha256").read_text("utf-8").split()[0]
            self.assertIn(sha_txt, full_text)

            # 3. CSP meta tag restricts loading to 'self' (R3)
            self.assertEqual(len(parser.csp_contents), 1)
            csp = parser.csp_contents[0]
            self.assertIn("default-src 'none'", csp)
            self.assertIn("script-src 'self'", csp)
            self.assertIn("style-src 'self'", csp)

            # 4. Zero external scripts, styles, images, or fonts; only <a href> allowed (R3)
            self.assertEqual(parser.external_asset_refs, [])
            self.assertTrue(len(parser.outbound_anchor_hrefs) >= 1)
            for fpath in dist.rglob("*"):
                if fpath.is_file() and fpath.suffix in {".html", ".css", ".js"}:
                    for line in fpath.read_text("utf-8").splitlines():
                        if re.search(r'(src|href)="https?://', line):
                            self.assertIn("<a ", line, f"non-anchor external ref in {fpath}: {line}")

            # 5. Every chart has an adjacent <table> inside .chart-table-pair (R4)
            self.assertEqual(parser.chart_containers, 4)
            self.assertEqual(len(parser.completed_pairs), 4)
            for pair in parser.completed_pairs:
                self.assertEqual(pair["charts"], 1)
                self.assertEqual(pair["tables"], 1)
            self.assertGreaterEqual(parser.table_count, 5)

            # 6. Single-dataset placeholder is present when index.json has 1 entry (R7)
            self.assertIn("Only one snapshot dataset is currently listed", full_text)

    def test_multi_dataset_history_renders_time_series_and_main_chain_omits_synthetic_banner(
        self,
    ) -> None:
        fixture = json.loads((DASHBOARD_DIR / "data" / "fixture.dataset.v1.json").read_text("utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            dist = Path(tmp) / "dist"
            data_dir.mkdir()
            (data_dir / "dataset.v1.schema.json").write_text(
                (DASHBOARD_DIR / "data" / "dataset.v1.schema.json").read_text("utf-8"),
                encoding="utf-8",
            )

            ds1 = copy.deepcopy(fixture)
            ds1["chain"] = "main"
            ds1["block"]["height"] = 880000
            ds1["block"]["hash"] = "0000000000000000000111111111111111111111111111111111111100880000"
            ds1["exposed_share_bp"]["basis_points"] = 2600

            ds2 = copy.deepcopy(fixture)
            ds2["chain"] = "main"
            ds2["block"]["height"] = 890000
            ds2["block"]["hash"] = "0000000000000000000222222222222222222222222222222222222200890000"
            ds2["exposed_share_bp"]["basis_points"] = 2500

            (data_dir / "880000.json").write_text(json.dumps(ds1), encoding="utf-8")
            (data_dir / "890000.json").write_text(json.dumps(ds2), encoding="utf-8")
            (data_dir / "index.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "datasets": [
                            {
                                "chain": "main",
                                "file": "880000.json",
                                "hash": ds1["block"]["hash"],
                                "height": 880000,
                                "time": 1740000000,
                            },
                            {
                                "chain": "main",
                                "file": "890000.json",
                                "hash": ds2["block"]["hash"],
                                "height": 890000,
                                "time": 1750000000,
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )

            build.build_site(data_dir, dist, lang="en")
            index_html = (dist / "index.html").read_text("utf-8")
            self.assertNotIn("SYNTHETIC DATA — NOT REAL", index_html)
            self.assertNotIn("Only one snapshot dataset is currently listed", index_html)
            self.assertIn("880,000", index_html)
            self.assertIn("890,000", index_html)
            self.assertIn("26.00%", index_html)
            self.assertIn("25.00%", index_html)

    def test_chinese_bilingual_build_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "dist_zh"
            build.build_site(DASHBOARD_DIR / "data", dist, lang="zh")
            html_zh = (dist / "index.html").read_text("utf-8")
            self.assertIn('lang="zh"', html_zh)
            self.assertIn("比特幣量子暴露儀表板", html_zh)
            self.assertIn("SYNTHETIC DATA — NOT REAL", html_zh)
            self.assertIn("5,000,000.00 BTC", html_zh)

    def test_wcag_aa_color_contrast_pairs_in_light_and_dark_themes(self) -> None:
        # Every primary/secondary/muted/link/tag/banner text pair must meet WCAG AA >= 4.5:1.
        pairs = [
            # Light theme
            ("#0f172a", "#f8fafc"),
            ("#0f172a", "#ffffff"),
            ("#334155", "#ffffff"),
            ("#475569", "#ffffff"),
            ("#475569", "#f1f5f9"),
            ("#1e40af", "#ffffff"),
            ("#fff7ed", "#7c2d12"),
            ("#7c2d12", "#ffedd5"),
            ("#b42318", "#fee4e2"),
            ("#1d4ed8", "#dbeafe"),
            ("#0f766e", "#ccfbf1"),
            # Dark theme
            ("#f8fafc", "#0b1120"),
            ("#f8fafc", "#111827"),
            ("#e2e8f0", "#111827"),
            ("#cbd5e1", "#111827"),
            ("#cbd5e1", "#1e293b"),
            ("#93c5fd", "#111827"),
            ("#fff7ed", "#9a3412"),
            ("#f97066", "#451a1a"),
            ("#60a5fa", "#172554"),
            ("#2dd4bf", "#134e4a"),
        ]
        for fg, bg in pairs:
            ratio = contrast_ratio(fg, bg)
            self.assertGreaterEqual(
                ratio, 4.5, f"contrast {fg} on {bg} is {ratio:.2f}:1 (< 4.5:1 WCAG AA)"
            )


if __name__ == "__main__":
    unittest.main()
