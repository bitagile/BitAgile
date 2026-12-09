# Implement: D2

1. **Fixture first.** Write `data/fixture.dataset.v1.json` so it matches D1's design §4 exactly, with `chain: "synthetic"`. Add a check that validates it against a copy of the D1 schema, or against D1's schema file if that file exists by then.
2. **Strings.** Create `strings.en.json`, which holds every piece of user-visible text. Optionally add `strings.zh.json`.
3. **Build script.** Write `build.py` to render `templates/index.html` and `templates/methodology.html` into `dist/`, pre-rendering every figure and table (R2). Embed the dataset as JSON inside the page for `charts.js`.
4. **CSS.** Implement the light and dark themes, the responsive layout, and the contrast requirements.
5. **Charts.** In `charts.js`, draw SVG bar, stacked-bar, and line charts from the embedded JSON. Keyboard focus on a bar shows its value. Each chart sits next to its table.
6. **Tests** (`site/dashboard/tests/`, Python stdlib `unittest`):
   - headline figures and tables are present in `dist/index.html` without JS;
   - no external `src`/`href` except in `<a>`;
   - the CSP meta tag is present;
   - every chart has an adjacent table;
   - the synthetic banner appears when `chain == "synthetic"`.
7. **Screenshots.** Open `dist/index.html` locally in light and dark mode, at about 1280 px and 390 px wide, and attach the screenshots to the handoff.
8. **Handoff.** Write `handoff.md`, then stop.

## Validation commands (include them in the handoff with exit codes)

```bash
cd site/dashboard && python3 build.py --lang en && python3 -m unittest discover -s tests -v
grep -rnE '(src|href)="https?://' site/dashboard/dist/ | grep -v '<a ' ; echo "external-asset-matches: $?"   # expect exit 1 (no matches)
git status --short
```

## Rules

- No commits, no pushes.
- Only the allowed paths.
- No network-installed dependencies.
- Never present synthetic numbers as real.
