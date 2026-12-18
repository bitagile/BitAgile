# Bitcoin Quantum Exposure Dashboard (`site/dashboard/`)

Static, zero-dependency public dashboard rendering BitAgile Track D1 aggregate UTXO quantum public-key exposure datasets (`dataset.v1.schema.json`).

## Design Guarantees

- **Zero external runtime or build dependencies**: Built purely with the Python 3 standard library (`build` / `build.py`), vanilla CSS custom properties (`assets/site.css`), and a dependency-free ES module (`assets/charts.js`).
- **Pre-rendered numbers without JavaScript (R2)**: Every headline metric, block height, block hash, dataset SHA-256 checksum, data table, limitation, and project pledge is pre-rendered directly into `dist/index.html` and `dist/methodology.html`. JavaScript only progressively enhances the chart containers with keyboard-accessible, pattern-coded SVGs.
- **Zero third-party requests (R3)**: No CDNs, web fonts, analytics, or external `fetch` calls. Enforced by `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'">`.
- **Synthetic fixture labeling**: When `chain == "synthetic"`, every rendered page displays a high-contrast **`SYNTHETIC DATA — NOT REAL`** banner.
- **Bilingual (`--lang en` / `--lang zh`)**: All user-facing prose resides in `strings.en.json` (authoritative) and `strings.zh.json`.

## Build & Verify

```bash
cd site/dashboard

# Build English static site into dist/ (or pass --lang zh for Chinese)
./build --lang en
# Equivalent invocation:
python3 build.py --lang en

# Run offline HTML, CSP, accessibility, contrast, and schema unit tests
python3 -m unittest discover -s tests -v
```

## Switching from the Synthetic Fixture to Mainnet Data

Once `tools/exposure-pipeline` produces `<height>-<hash12>.json` and `index.json` under `data/exposure/`, point `--data-dir` at `../../data/exposure`:

```bash
./build --lang en --data-dir ../../data/exposure --out-dir dist
```

## Automated GitHub Pages Deployment

`.github/workflows/deploy-exposure-dashboard.yml` runs the offline test suite and builds both English (`dist/`) and Chinese (`dist/zh/`) static sites on changes under `site/dashboard/` or `data/exposure/`:

- **Pull requests**: runs `tests/test_dashboard.py` and verifies both language builds without deploying.
- **Push to `main` / manual `workflow_dispatch`**: automatically deploys `site/dashboard/dist` to GitHub Pages (one-time repository setting: **Settings → Pages → Build and deployment → Source: GitHub Actions**).
- **Automatic dataset cutover**: the workflow reads `data/exposure/index.json` when present (falling back to the synthetic fixture under `site/dashboard/data` otherwise), so committing a real mainnet `exposure-pipeline` snapshot automatically publishes live figures and drops the synthetic banner.
