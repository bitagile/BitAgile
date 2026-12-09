# Design: exposure dashboard site (binding)

## 1. Stack

- Static output in `site/dashboard/dist/`, with no server code.
- `site/dashboard/build.py` uses only the Python 3 standard library. It reads `data/*.json` (a fixture for now) and `strings.<lang>.json`, then renders `templates/*.html` with `string.Template` or simple replacement. No template-engine dependency.
- Client JS: `assets/charts.js`, an ES module with no dependencies that draws SVG charts from a `<script type="application/json">` block embedded at build time. No `fetch` is needed.
- CSS: one `assets/site.css` file using system font stacks and CSS custom properties for the light and dark themes.

## 2. Page structure (single page plus a methodology page)

1. **Headline:** "X BTC (Y% of supply) is held in outputs whose public keys are already on chain", followed by "as of block H (hash…), methodology vN". Y is computed from `exposed_share_bp`.
2. **Tier breakdown:**
   - T1: long exposure
   - T2: exposed only when spent
   - T3: protected
   Shown as a bar chart plus a table.
3. **By class:** P2PK, P2TR key path, reused hash, revealed script, and so on. Shown as a bar chart plus a table, with a one-sentence definition next to each class.
4. **By creation year:** stacked bars per year by tier, plus a table.
5. **Satoshi-era P2PK:** its own callout with neutral wording, and the ownership disclaimer copied from the methodology.
6. **History:** a line chart of T1 share over datasets, plus a table, or a placeholder if there is only one dataset.
7. **Limitations:** the full list from `METHODOLOGY.md`, rendered on the main page.
8. **Data and reproduce:** download links for the dataset JSON, `.sha256`, and the schema, plus the exact pipeline command and the repository link.
9. **About:** the project pledges, a link to `github.com/bitagile/BitAgile`, and `security@bitagile.org` for reporting data errors.

## 3. Visual rules

- Number formatting:
  - BTC to 2 decimal places in prose, with exact sats available in tables;
  - percentages to 2 decimal places, derived from integer basis points;
  - thousands separators according to the language.
- Use at most 4 categorical colors. Pair every color with a pattern or direct label. Meet WCAG AA contrast in both themes.
- No animations. If any are added later, honor `prefers-reduced-motion`.
- The layout is responsive down to 360 px wide. Tables scroll horizontally inside their container.

## 4. Fixture

- Path: `site/dashboard/data/fixture.dataset.v1.json`. It is schema-valid and plausible, but must not look like real data: use round numbers, and set `chain` to `"synthetic"`.
- When `chain` is `"synthetic"`, the build stamps a "SYNTHETIC DATA — NOT REAL" banner on every page.
