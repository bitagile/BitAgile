# Handoff: Track D2 — Static Public Exposure Dashboard Site (`site/dashboard/`)

## 1. Summary

Implemented BitAgile Track D2 (`12-09-rd2-exposure-dashboard-site`), the static public **Bitcoin Quantum Exposure Dashboard** website (`docs/influence-plan.md` §3). The build script (`site/dashboard/build` / `site/dashboard/build.py`) uses **only the Python 3 standard library**, validates input datasets against `dataset.v1.schema.json`, pre-renders every headline figure, block height, short/full block hash, methodology version, SHA-256 checksum, data table, limitation, and project pledge into static HTML (`dist/index.html` and `dist/methodology.html`) without requiring JavaScript (`R2`), enforces a strict `'self'` Content-Security-Policy with zero third-party requests (`R3`), meets WCAG AA contrast across light and dark themes with pattern-coded, keyboard-focusable SVG charts (`R4`), stamps a prominent **`SYNTHETIC DATA — NOT REAL`** banner whenever `chain == "synthetic"` (`design.md` §4), and ships complete English (`strings.en.json`) and Chinese (`strings.zh.json`) localization bundles (`R8`).

## 2. Deliverables & Paths

- `site/dashboard/build` & `site/dashboard/build.py` — Executable zero-dependency Python 3 stdlib static site generator (`--lang en|zh`, `--data-dir`, `--out-dir`, `--dataset`) + recursive JSON Schema v1 validator and pure integer half-to-even basis-point / BTC formatter.
- `site/dashboard/data/dataset.v1.schema.json` — Track D1 dataset schema v1 contract (including `"synthetic"` in the `chain` enum for fixture development).
- `site/dashboard/data/fixture.dataset.v1.json` & `site/dashboard/data/index.json` — Round-number synthetic fixture (`chain: "synthetic"`, `20,000,000.00 BTC` across `100,000,000` outputs at block `900,000`, `T1 = 5,000,000.00 BTC` / `25.00%`, exact satoshi reconciliation across all tiers, classes, script templates, and creation years).
- `site/dashboard/strings.en.json` & `site/dashboard/strings.zh.json` — Complete authoritative English UI/prose strings and Chinese translation.
- `site/dashboard/templates/{index.html, methodology.html}` — Pre-rendered HTML templates covering all 9 `design.md` §2 sections (Headline & provenance, Tier breakdown, Class breakdown with 1-sentence definitions, Raw script templates, Creation-year stacked breakdown, Early-era `<= 54,316` `P2PK` callout + Patoshi disclaimer, Historical time series / 1-dataset placeholder, Full 6-item Limitations on the main page, Data downloads & reproduction command, and About & 5 Project Pledges).
- `site/dashboard/assets/site.css` — System-font, responsive (`>= 360px`), zero-animation stylesheet supporting light and dark (`prefers-color-scheme: dark`) color schemes using strictly 4 categorical colors at WCAG AA (`>= 4.5:1`) contrast.
- `site/dashboard/assets/charts.js` — Dependency-free ES module rendering horizontal bar, stacked-bar, and historical line SVG charts from embedded `<script id="exposure-payload" type="application/json">`, pairing every series color with an SVG hatch/dot/stripe `<pattern>` and keyboard `Tab` focus live readouts (`aria-live="polite"`).
- `site/dashboard/tests/test_dashboard.py` — Python stdlib `unittest` suite verifying schema validation, no-JS figures & tables, CSP meta tag, zero non-anchor external URLs, adjacent chart-table pairs, synthetic banner toggling, 1-dataset vs. multi-dataset history rendering, Chinese `--lang zh` build, and programmatic WCAG AA contrast ratios.
- `site/dashboard/screenshots/` — Local macOS WebKit screenshots across light/dark modes and desktop/mobile widths:
  - ![Desktop Light (1280px)](../../../site/dashboard/screenshots/desktop-light-1280.png)
  - ![Desktop Dark (1280px)](../../../site/dashboard/screenshots/desktop-dark-1280.png)
  - ![Mobile Light (390px)](../../../site/dashboard/screenshots/mobile-light-390.png)
  - ![Mobile Dark (390px)](../../../site/dashboard/screenshots/mobile-dark-390.png)
- `site/dashboard/{README.md, .gitignore}` — Documentation and build output ignores (`dist/`, `__pycache__/`).

## 3. Verification Commands & Outputs

Executed from `/Users/isaac/workspace/AI/BitAgile` on branch `feat/rd2-exposure-dashboard-site`:

1. `cd site/dashboard && python3 build.py --lang en && python3 -m unittest discover -s tests -v`
   - Output: `built .../site/dashboard/dist (lang=en)` followed by `Ran 5 tests in 0.032s — OK` (`./build --lang en` and `./build --lang zh` also verified).
   - Exit code: `0`
2. `grep -rnE '(src|href)="https?://' site/dashboard/dist/ | grep -v '<a ' ; echo "external-asset-matches: $?"`
   - Output: `external-asset-matches: 1` (zero external scripts, styles, fonts, or images; outbound URLs appear exclusively on `<a href="...">` links).
   - Exit code: `1` on the filtered `grep` pipeline (expected: no matches).
3. `git status --short` (verified on staged tree prior to commit)
   - Only `site/dashboard/` and `.trellis/tasks/12-09-rd2-exposure-dashboard-site/handoff.md` staged (`dist/` ignored via `site/dashboard/.gitignore`).
   - Exit code: `0`

## 4. Key Design Decisions

- **Pure Integer Formatting in `build.py`**: Both BTC (`format_btc_2dp`) and percentages (`format_bp_pct` / `compute_basis_points`) use integer half-to-even arithmetic over exact satoshis and basis points, matching Track D1's Rust pipeline with zero floating-point drift.
- **Triple Redundancy on Visual Encodings (`R4`)**: Every series in `charts.js` combines (1) one of 4 WCAG-checked categorical colors, (2) a distinct geometric SVG `<pattern>` (`pat-t1` diagonal hatch, `pat-t2` dots, `pat-t3` vertical stripes, `pat-other` horizontal lines), and (3) inline monospace BTC + percentage text labels plus an adjacent `<table>`.
- **Strict `'self'` CSP Without Inline Executable Scripts**: Dataset chart points are embedded inside `<script id="exposure-payload" type="application/json">` (inert JSON data, not executable script), allowing `script-src 'self'` without `'unsafe-inline'`.

## 5. Deviations / Open Questions

- None. Every `design.md` §1–§4 rule and `prd.md` R1–R8 criterion is satisfied.

## 6. Review Notes

- Branch: `feat/rd2-exposure-dashboard-site` (branched from `main` `7d97597`).
- Not merged; ready for review alongside Track D1 (PR #31).

## 7. Next Steps

- After Track D1 (PR #31) and Track D2 pass review and the project owner runs `exposure-pipeline` against an unpruned mainnet node, run `./build --lang en --data-dir ../../data/exposure --out-dir dist` (and `--lang zh` to `dist/zh/`) to publish v1 without the synthetic banner.
