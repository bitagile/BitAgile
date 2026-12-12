#!/usr/bin/env python3
"""Zero-dependency static builder for the Bitcoin Quantum Exposure Dashboard (Track D2).

Uses only the Python 3 standard library. Validates datasets against `dataset.v1.schema.json`,
pre-renders every headline figure, provenance field, and table into static HTML (R2), copies
static assets and downloadable JSON/.sha256 artifacts into `dist/`, and embeds chart data for
progressive SVG enhancement by `assets/charts.js`.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import html
import json
import re
import shutil
import string
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent

CLASS_TIER_MAP = {
    "P2PK_EXPOSED": "T1",
    "P2TR_KEYPATH_EXPOSED": "T1",
    "REUSED_HASH_EXPOSED": "T1",
    "SCRIPT_REVEALED": "T1",
    "HASH_PROTECTED": "T2",
    "P2MR": "T3",
    "OTHER": "OTHER",
}

CLASS_ORDER = [
    "P2PK_EXPOSED",
    "P2TR_KEYPATH_EXPOSED",
    "REUSED_HASH_EXPOSED",
    "SCRIPT_REVEALED",
    "HASH_PROTECTED",
    "P2MR",
    "OTHER",
]

OUTPUT_TYPE_ORDER = [
    "p2pk",
    "p2pkh",
    "p2sh",
    "p2wpkh",
    "p2wsh",
    "p2tr",
    "witness_v2",
    "nonstandard",
    "op_return",
]


def round_div_half_to_even(numerator: int, denominator: int) -> int:
    """Computes `round_half_to_even(numerator / denominator)` using pure integer arithmetic."""
    if denominator <= 0:
        return 0
    quot, rem = divmod(numerator, denominator)
    twice_rem = rem * 2
    if twice_rem > denominator:
        return quot + 1
    if twice_rem < denominator:
        return quot
    return quot + 1 if (quot & 1) == 1 else quot


def compute_basis_points(part_sats: int, total_sats: int) -> int:
    """Computes integer basis points (0..10000) rounded half-to-even."""
    if total_sats <= 0:
        return 0
    bp = round_div_half_to_even(part_sats * 10_000, total_sats)
    return min(10_000, max(0, bp))


def format_int(n: int) -> str:
    """Formats an integer with thousands separators."""
    return f"{n:,}"


def format_btc_2dp(sats: int) -> str:
    """Formats satoshis as BTC to 2 decimal places using integer half-to-even rounding."""
    # 1 BTC = 100,000,000 sats -> 0.01 BTC = 1,000,000 sats
    centi_btc = round_div_half_to_even(sats, 1_000_000)
    whole, frac = divmod(centi_btc, 100)
    return f"{whole:,}.{frac:02d}"


def format_bp_pct(bp: int) -> str:
    """Formats integer basis points as a 2-decimal percentage string (e.g. 2500 -> '25.00')."""
    whole, frac = divmod(bp, 100)
    return f"{whole}.{frac:02d}"


def validate_schema(root_schema: dict[str, Any], schema: dict[str, Any], instance: Any, path: str = "$") -> None:
    """Validates `instance` against `dataset.v1.schema.json` using Python stdlib only."""
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/"):
            raise ValueError(f"{path}: unsupported $ref {ref}")
        target: Any = root_schema
        for part in ref[2:].split("/"):
            target = target[part]
        validate_schema(root_schema, target, instance, path)
        return

    expected_type = schema.get("type")
    if expected_type == "object":
        if not isinstance(instance, dict):
            raise ValueError(f"{path}: expected object, got {type(instance).__name__}")
    elif expected_type == "integer":
        if isinstance(instance, bool) or not isinstance(instance, int):
            raise ValueError(f"{path}: expected integer, got {instance!r}")
    elif expected_type == "string":
        if not isinstance(instance, str):
            raise ValueError(f"{path}: expected string, got {instance!r}")

    if "const" in schema and instance != schema["const"]:
        raise ValueError(f"{path}: expected const {schema['const']!r}, got {instance!r}")

    if "enum" in schema and instance not in schema["enum"]:
        raise ValueError(f"{path}: {instance!r} not in enum {schema['enum']!r}")

    if isinstance(instance, int) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            raise ValueError(f"{path}: {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            raise ValueError(f"{path}: {instance} > maximum {schema['maximum']}")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            raise ValueError(f"{path}: len < {schema['minLength']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            raise ValueError(f"{path}: len > {schema['maxLength']}")
        if "pattern" in schema and not re.match(schema["pattern"], instance):
            raise ValueError(f"{path}: {instance!r} does not match {schema['pattern']}")

    if isinstance(instance, dict):
        for req in schema.get("required", []):
            if req not in instance:
                raise ValueError(f"{path}: missing required property {req!r}")
        props = schema.get("properties", {})
        pat_props = schema.get("patternProperties", {})
        allow_extra = schema.get("additionalProperties", True)

        for key, val in instance.items():
            matched = False
            child_path = f"{path}.{key}"
            if key in props:
                matched = True
                validate_schema(root_schema, props[key], val, child_path)
            for pat, sub_schema in pat_props.items():
                if re.match(pat, key):
                    matched = True
                    validate_schema(root_schema, sub_schema, val, child_path)
            if not matched and allow_extra is False:
                raise ValueError(f"{path}: disallowed additional property {key!r}")


def esc(text: Any) -> str:
    return html.escape(str(text), quote=True)


def render_template(template_text: str, context: dict[str, str]) -> str:
    return string.Template(template_text).safe_substitute(context)


def build_site(
    data_dir: Path,
    out_dir: Path,
    lang: str = "en",
    dataset_filename: str | None = None,
) -> Path:
    strings_path = HERE / f"strings.{lang}.json"
    if not strings_path.exists():
        raise FileNotFoundError(f"missing language bundle: {strings_path}")
    strings: dict[str, str] = json.loads(strings_path.read_text(encoding="utf-8"))

    schema_path = data_dir / "dataset.v1.schema.json"
    if not schema_path.exists():
        schema_path = HERE / "data" / "dataset.v1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))

    index_path = data_dir / "index.json"
    index_data = json.loads(index_path.read_text(encoding="utf-8"))
    entries = sorted(index_data.get("datasets", []), key=lambda d: int(d["height"]))
    if not entries and dataset_filename is None:
        raise ValueError(f"no datasets listed in {index_path}")

    chosen_file = dataset_filename or entries[-1]["file"]
    dataset_path = data_dir / chosen_file
    dataset_bytes = dataset_path.read_bytes()
    dataset_sha256 = hashlib.sha256(dataset_bytes).hexdigest()
    dataset = json.loads(dataset_bytes.decode("utf-8"))
    validate_schema(schema, schema, dataset)

    # Validate and load all datasets listed in index.json for the History section (R7).
    history_records: list[dict[str, Any]] = []
    for entry in entries:
        ep = data_dir / entry["file"]
        eb = ep.read_bytes()
        ed = json.loads(eb.decode("utf-8"))
        validate_schema(schema, schema, ed)
        history_records.append(ed)

    total_sats = int(dataset["totals"]["sats"])
    total_outputs = int(dataset["totals"]["outputs"])
    height = int(dataset["block"]["height"])
    height_fmt = format_int(height)
    full_hash = str(dataset["block"]["hash"])
    short_hash = f"{full_hash[:10]}…{full_hash[-6:]}"
    block_utc = datetime.datetime.fromtimestamp(
        int(dataset["block"]["time"]), tz=datetime.timezone.utc
    ).strftime("%Y-%m-%d %H:%M")

    t1_sats = int(dataset["by_tier"]["T1"]["sats"])
    t1_outputs = int(dataset["by_tier"]["T1"]["outputs"])
    t2_sats = int(dataset["by_tier"]["T2"]["sats"])
    t2_outputs = int(dataset["by_tier"]["T2"]["outputs"])
    t3_sats = int(dataset["by_tier"]["T3"]["sats"])
    t3_outputs = int(dataset["by_tier"]["T3"]["outputs"])

    exposed_bp = int(dataset["exposed_share_bp"]["basis_points"])
    t2_bp = compute_basis_points(t2_sats, total_sats)
    t3_bp = compute_basis_points(t3_sats, total_sats)

    # Synthetic banner (R6 / design §4)
    if dataset["chain"] == "synthetic":
        synthetic_banner_html = (
            '<div class="synthetic-banner" role="status">'
            '<div class="synthetic-banner-inner">'
            f'<span class="synthetic-badge">{esc(strings["synthetic_banner_badge"])}</span>'
            f'<span>{esc(strings["synthetic_banner_detail"])}</span>'
            "</div></div>"
        )
    else:
        synthetic_banner_html = ""

    # Section 1: Tier rows + chart items
    tier_rows: list[str] = []
    tier_chart_items: list[dict[str, Any]] = []
    for tier_key, tag_cls, t_sats, t_out, t_bp in [
        ("T1", "t1", t1_sats, t1_outputs, exposed_bp),
        ("T2", "t2", t2_sats, t2_outputs, t2_bp),
        ("T3", "t3", t3_sats, t3_outputs, t3_bp),
    ]:
        t_name = strings[f"tier_{tier_key}_name"]
        t_desc = strings[f"tier_{tier_key}_desc"]
        btc_str = format_btc_2dp(t_sats)
        sats_str = format_int(t_sats)
        out_str = format_int(t_out)
        pct_str = format_bp_pct(t_bp)
        tier_rows.append(
            "<tr>"
            f'<td><span class="tier-tag {tag_cls}">{esc(t_name)}</span></td>'
            f"<td>{esc(t_desc)}</td>"
            f'<td class="num">{esc(btc_str)}</td>'
            f'<td class="num">{esc(sats_str)}</td>'
            f'<td class="num">{esc(out_str)}</td>'
            f'<td class="num">{esc(pct_str)}%</td>'
            "</tr>"
        )
        tier_chart_items.append(
            {
                "label": t_name,
                "series": tier_key,
                "sats": t_sats,
                "btc_fmt": btc_str,
                "sats_fmt": sats_str,
                "outputs_fmt": out_str,
                "pct_fmt": pct_str,
            }
        )

    # Section 2: Class rows + chart items
    class_rows: list[str] = []
    class_chart_items: list[dict[str, Any]] = []
    for cls_key in CLASS_ORDER:
        bucket = dataset["by_class"][cls_key]
        c_sats = int(bucket["sats"])
        c_out = int(bucket["outputs"])
        c_bp = compute_basis_points(c_sats, total_sats)
        effective_tier = (
            "T1" if (cls_key == "P2MR" and dataset["chain"] == "main") else CLASS_TIER_MAP[cls_key]
        )
        tag_cls = effective_tier.lower()
        c_label = strings[f"class_{cls_key}_label"]
        c_def = strings[f"class_{cls_key}_def"]
        btc_str = format_btc_2dp(c_sats)
        sats_str = format_int(c_sats)
        out_str = format_int(c_out)
        pct_str = format_bp_pct(c_bp)
        class_rows.append(
            "<tr>"
            f"<td><code>{esc(c_label)}</code></td>"
            f'<td><span class="tier-tag {tag_cls}">{esc(effective_tier)}</span></td>'
            f"<td>{esc(c_def)}</td>"
            f'<td class="num">{esc(btc_str)}</td>'
            f'<td class="num">{esc(sats_str)}</td>'
            f'<td class="num">{esc(out_str)}</td>'
            f'<td class="num">{esc(pct_str)}%</td>'
            "</tr>"
        )
        class_chart_items.append(
            {
                "label": c_label,
                "series": effective_tier,
                "sats": c_sats,
                "btc_fmt": btc_str,
                "sats_fmt": sats_str,
                "outputs_fmt": out_str,
                "pct_fmt": pct_str,
            }
        )

    # Section 3: Raw script output types
    output_rows: list[str] = []
    for otype in OUTPUT_TYPE_ORDER:
        bucket = dataset["by_output_type"][otype]
        o_sats = int(bucket["sats"])
        o_out = int(bucket["outputs"])
        o_bp = compute_basis_points(o_sats, total_sats)
        output_rows.append(
            "<tr>"
            f"<td><code>{esc(otype)}</code></td>"
            f'<td class="num">{esc(format_btc_2dp(o_sats))}</td>'
            f'<td class="num">{esc(format_int(o_sats))}</td>'
            f'<td class="num">{esc(format_int(o_out))}</td>'
            f'<td class="num">{esc(format_bp_pct(o_bp))}%</td>'
            "</tr>"
        )

    # Section 4: Creation year rows + stacked chart items
    year_rows: list[str] = []
    year_chart_items: list[dict[str, Any]] = []
    for year_str in sorted(dataset["by_creation_year"].keys()):
        ymap = dataset["by_creation_year"][year_str]
        y_t1 = int(ymap["T1"]["sats"])
        y_t2 = int(ymap["T2"]["sats"])
        y_t3 = int(ymap["T3"]["sats"])
        y_out = (
            int(ymap["T1"]["outputs"])
            + int(ymap["T2"]["outputs"])
            + int(ymap["T3"]["outputs"])
        )
        year_rows.append(
            "<tr>"
            f"<td><strong>{esc(year_str)}</strong></td>"
            f'<td class="num">{esc(format_btc_2dp(y_t1))}</td>'
            f'<td class="num">{esc(format_btc_2dp(y_t2))}</td>'
            f'<td class="num">{esc(format_btc_2dp(y_t3))}</td>'
            f'<td class="num">{esc(format_int(y_out))}</td>'
            "</tr>"
        )
        year_chart_items.append(
            {
                "year": year_str,
                "t1_sats": y_t1,
                "t2_sats": y_t2,
                "t3_sats": y_t3,
                "t1_btc_fmt": format_btc_2dp(y_t1),
                "t2_btc_fmt": format_btc_2dp(y_t2),
                "t3_btc_fmt": format_btc_2dp(y_t3),
            }
        )

    # Section 5: Satoshi-era P2PK
    sat_info = dataset["satoshi_era_p2pk"]
    sat_sats = int(sat_info["sats"])
    sat_outputs = int(sat_info["outputs"])
    sat_threshold = format_int(int(sat_info["height_threshold"]))

    # Section 6: History (1 dataset placeholder vs >=2 datasets time series)
    history_rows: list[str] = []
    history_points: list[dict[str, Any]] = []
    for rec in history_records:
        rh = int(rec["block"]["height"])
        rhash = str(rec["block"]["hash"])
        rshort = f"{rhash[:10]}…{rhash[-6:]}"
        rt1_sats = int(rec["by_tier"]["T1"]["sats"])
        rbp = int(rec["exposed_share_bp"]["basis_points"])
        rpct = format_bp_pct(rbp)
        history_rows.append(
            "<tr>"
            f'<td class="num">{esc(format_int(rh))}</td>'
            f"<td><code>{esc(rshort)}</code></td>"
            f'<td class="num">{esc(format_btc_2dp(rt1_sats))}</td>'
            f'<td class="num">{esc(rpct)}%</td>'
            "</tr>"
        )
        history_points.append(
            {
                "height": rh,
                "height_fmt": format_int(rh),
                "short_hash": rshort,
                "basis_points": rbp,
                "pct_fmt": rpct,
            }
        )

    if len(history_points) >= 2:
        history_chart_fallback = esc(strings["chart_noscript_note"])
    else:
        history_chart_fallback = esc(
            render_template(strings["history_single_placeholder"], {"height": height_fmt})
        )

    embedded_payload = {
        "focus_hint": strings["chart_focus_hint"],
        "tiers": tier_chart_items,
        "classes": class_chart_items,
        "years": year_chart_items,
        "history": history_points,
    }

    headline_lead = render_template(
        strings["headline_lead_template"],
        {
            "exposed_btc": format_btc_2dp(t1_sats),
            "exposed_pct": format_bp_pct(exposed_bp),
        },
    )
    headline_provenance = render_template(
        strings["headline_provenance_template"],
        {
            "height": height_fmt,
            "short_hash": short_hash,
            "block_utc": block_utc,
            "methodology_version": str(dataset["methodology_version"]),
            "schema_version": str(dataset["schema_version"]),
        },
    )

    context: dict[str, str] = {k: esc(v) for k, v in strings.items()}
    context.update(
        {
            "synthetic_banner_html": synthetic_banner_html,
            "headline_lead": esc(headline_lead),
            "headline_provenance": esc(headline_provenance),
            "short_hash": esc(short_hash),
            "full_hash": esc(full_hash),
            "dataset_sha256": esc(dataset_sha256),
            "core_version": esc(dataset["source"]["bitcoin_core_version"]),
            "pipeline_commit": esc(dataset["source"]["pipeline_commit"]),
            "chain_name": esc(dataset["chain"]),
            "total_btc": esc(format_btc_2dp(total_sats)),
            "total_outputs": esc(format_int(total_outputs)),
            "t1_btc": esc(format_btc_2dp(t1_sats)),
            "t1_pct": esc(format_bp_pct(exposed_bp)),
            "t1_outputs": esc(format_int(t1_outputs)),
            "t2_btc": esc(format_btc_2dp(t2_sats)),
            "t2_pct": esc(format_bp_pct(t2_bp)),
            "t2_outputs": esc(format_int(t2_outputs)),
            "t3_btc": esc(format_btc_2dp(t3_sats)),
            "t3_pct": esc(format_bp_pct(t3_bp)),
            "t3_outputs": esc(format_int(t3_outputs)),
            "section_tier_intro": esc(
                render_template(strings["section_tier_intro"], {"height": height_fmt})
            ),
            "section_class_intro": esc(
                render_template(strings["section_class_intro"], {"height": height_fmt})
            ),
            "section_output_type_intro": esc(
                render_template(strings["section_output_type_intro"], {"height": height_fmt})
            ),
            "section_year_intro": esc(
                render_template(strings["section_year_intro"], {"height": height_fmt})
            ),
            "section_satoshi_title": esc(
                render_template(strings["section_satoshi_title"], {"threshold": sat_threshold})
            ),
            "section_satoshi_summary": esc(
                render_template(
                    strings["section_satoshi_summary_template"],
                    {
                        "satoshi_btc": format_btc_2dp(sat_sats),
                        "satoshi_sats": format_int(sat_sats),
                        "satoshi_outputs": format_int(sat_outputs),
                        "threshold": sat_threshold,
                        "height": height_fmt,
                    },
                )
            ),
            "tier_rows_html": "\n                ".join(tier_rows),
            "class_rows_html": "\n                ".join(class_rows),
            "output_type_rows_html": "\n              ".join(output_rows),
            "year_rows_html": "\n                ".join(year_rows),
            "history_rows_html": "\n                ".join(history_rows),
            "history_chart_fallback": history_chart_fallback,
            "dataset_filename": esc(chosen_file),
            "raw_height": str(height),
            "embedded_chart_json": json.dumps(embedded_payload, ensure_ascii=False).replace(
                "</", "<\\/"
            ),
        }
    )

    if out_dir.exists():
        shutil.rmtree(out_dir)
    (out_dir / "assets").mkdir(parents=True, exist_ok=True)
    (out_dir / "data").mkdir(parents=True, exist_ok=True)

    # Copy CSS, JS, and downloadable dataset artifacts
    shutil.copy2(HERE / "assets" / "site.css", out_dir / "assets" / "site.css")
    shutil.copy2(HERE / "assets" / "charts.js", out_dir / "assets" / "charts.js")
    shutil.copy2(schema_path, out_dir / "data" / "dataset.v1.schema.json")
    shutil.copy2(index_path, out_dir / "data" / "index.json")

    for entry in entries:
        src_ds = data_dir / entry["file"]
        dst_ds = out_dir / "data" / entry["file"]
        shutil.copy2(src_ds, dst_ds)
        sha_hex = hashlib.sha256(src_ds.read_bytes()).hexdigest()
        (out_dir / "data" / f"{entry['file']}.sha256").write_text(
            f"{sha_hex}  {entry['file']}\n", encoding="utf-8"
        )

    if not (out_dir / "data" / chosen_file).exists():
        shutil.copy2(dataset_path, out_dir / "data" / chosen_file)
        (out_dir / "data" / f"{chosen_file}.sha256").write_text(
            f"{dataset_sha256}  {chosen_file}\n", encoding="utf-8"
        )

    index_tpl = (HERE / "templates" / "index.html").read_text(encoding="utf-8")
    meth_tpl = (HERE / "templates" / "methodology.html").read_text(encoding="utf-8")

    (out_dir / "index.html").write_text(render_template(index_tpl, context), encoding="utf-8")
    (out_dir / "methodology.html").write_text(
        render_template(meth_tpl, context), encoding="utf-8"
    )
    return out_dir


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the static Bitcoin Quantum Exposure Dashboard (Python 3 stdlib only)."
    )
    parser.add_argument(
        "--lang",
        default="en",
        choices=["en", "zh"],
        help="Language bundle to render (default: en).",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=HERE / "data",
        help="Directory containing index.json and dataset JSON files.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=HERE / "dist",
        help="Output directory for generated static files (default: dist/).",
    )
    parser.add_argument(
        "--dataset",
        default=None,
        help="Optional explicit dataset filename inside --data-dir.",
    )
    args = parser.parse_args(argv)
    out = build_site(
        data_dir=args.data_dir,
        out_dir=args.out_dir,
        lang=args.lang,
        dataset_filename=args.dataset,
    )
    print(f"built {out} (lang={args.lang})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
