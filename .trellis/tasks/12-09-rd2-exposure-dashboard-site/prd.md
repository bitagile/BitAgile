# Dashboard D2: static public exposure dashboard site

## Goal

Build the public **Bitcoin Quantum Exposure Dashboard** website (`docs/influence-plan.md` §3). It renders the D1 dataset as a fast, accessible, static site. Every figure on the site states its block height, block hash, and methodology, and the limitations sit right next to the numbers.

## Read first

- `docs/influence-plan.md` §3 and §7: dashboard rules and the don'ts (no alarmism, no naming and shaming).
- `.trellis/tasks/12-09-rd1-exposure-dataset-pipeline/design.md` §4, which defines dataset schema v1. **This is the contract.**
- This task's `design.md`. **It is binding.**

## Dependencies

- None to start. Develop against a **synthetic fixture** dataset that conforms to schema v1. Label it clearly as synthetic, both in the file and on the rendered page.
- Switching from the fixture to the first real dataset happens after D1 passes review and the owner has run it on mainnet. That switch is a separate small change and is not part of this task.

## Allowed paths

- `site/dashboard/` (new)
- `.trellis/tasks/12-09-rd2-exposure-dashboard-site/handoff.md`

## Requirements

- R1 **Pages and sections.** Follow design §2: headline, breakdowns, history, methodology and limitations, data download, and about (pledges plus a link to the repo).
- R2 **Numbers without JavaScript.** A build step pre-renders every figure and table into static HTML from the dataset JSON. JavaScript only enhances the page with charts.
- R3 **No third-party requests.**
  - No CDNs, analytics, external fonts, or trackers.
  - Add a `Content-Security-Policy` meta tag that restricts loading to `'self'`.
  - Outbound links (`<a href>`) are allowed.
- R4 **Accessibility.**
  - Every chart has an equivalent data table.
  - Color is never the only way information is encoded.
  - Text contrast is at least WCAG AA.
  - Charts and controls work with the keyboard.
  - Light and dark color schemes both work, via `prefers-color-scheme`.
- R5 **Provenance on every figure.** Show the height, a short block hash linking to the full hash, the methodology version, and the dataset SHA-256 on the page and in each download.
- R6 **Tone.** Use neutral wording, and state every number with its as-of block. No "Bitcoin is about to be hacked" framing (influence plan §7). Show the limitations section on the main page, not hidden behind a link.
- R7 **History.** If `index.json` lists two or more datasets, render a time series. With one dataset, show an explanatory placeholder.
- R8 **Bilingual-ready.** All strings live in a single `strings.en.json`, and the build accepts `--lang`. Add a `strings.zh.json` with a Chinese translation, which is allowed and encouraged. English is authoritative.

## Acceptance Criteria

- [ ] `site/dashboard/build` (a script; Python stdlib or Node without network-installed dependencies, documented in the README) renders `dist/` from the fixture dataset.
- [ ] With JavaScript disabled, every headline figure and table is present in `dist/index.html`. A test checks this by parsing the HTML.
- [ ] `grep -rE "(src|href)=\"https?://" dist/` matches only `<a>` links. No external scripts, styles, images, or fonts are loaded. A test checks this.
- [ ] A CSP meta tag is present.
- [ ] Every chart has an adjacent `<table>` alternative.
- [ ] The synthetic fixture is visibly labeled "SYNTHETIC DATA — NOT REAL" on the rendered page.
- [ ] Screenshots of the light and dark modes at desktop and mobile widths are attached in the handoff (any local browser).
- [ ] `handoff.md` contains all 7 sections.

## Out of Scope

- Hosting and DNS (`dashboard.bitagile.org` or similar; the owner handles this), the real mainnet dataset, server-side code, and user accounts.
