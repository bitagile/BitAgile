// Bitcoin Quantum Exposure Dashboard — Dependency-free accessible SVG chart enhancer.
// Reads embedded JSON from `#exposure-payload`; zero network requests; keyboard accessible.

const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  return el;
}

function buildPatternDefs() {
  const defs = svgEl("defs");

  // T1: diagonal stripe hatch
  const p1 = svgEl("pattern", {
    id: "pat-t1",
    width: 8,
    height: 8,
    patternUnits: "userSpaceOnUse",
    patternTransform: "rotate(45)",
  });
  p1.appendChild(svgEl("rect", { width: 8, height: 8, fill: "var(--cat-t1)" }));
  p1.appendChild(
    svgEl("line", {
      x1: 0,
      y1: 0,
      x2: 0,
      y2: 8,
      stroke: "var(--bg-surface)",
      "stroke-width": 2.2,
      "stroke-opacity": 0.35,
    })
  );
  defs.appendChild(p1);

  // T2: dotted / cross pattern
  const p2 = svgEl("pattern", {
    id: "pat-t2",
    width: 8,
    height: 8,
    patternUnits: "userSpaceOnUse",
  });
  p2.appendChild(svgEl("rect", { width: 8, height: 8, fill: "var(--cat-t2)" }));
  p2.appendChild(
    svgEl("circle", {
      cx: 4,
      cy: 4,
      r: 1.5,
      fill: "var(--bg-surface)",
      "fill-opacity": 0.4,
    })
  );
  defs.appendChild(p2);

  // T3: vertical stripe pattern
  const p3 = svgEl("pattern", {
    id: "pat-t3",
    width: 6,
    height: 6,
    patternUnits: "userSpaceOnUse",
  });
  p3.appendChild(svgEl("rect", { width: 6, height: 6, fill: "var(--cat-t3)" }));
  p3.appendChild(
    svgEl("line", {
      x1: 3,
      y1: 0,
      x2: 3,
      y2: 6,
      stroke: "var(--bg-surface)",
      "stroke-width": 1.6,
      "stroke-opacity": 0.4,
    })
  );
  defs.appendChild(p3);

  // OTHER: horizontal rule pattern
  const p4 = svgEl("pattern", {
    id: "pat-other",
    width: 8,
    height: 6,
    patternUnits: "userSpaceOnUse",
  });
  p4.appendChild(svgEl("rect", { width: 8, height: 6, fill: "var(--cat-other)" }));
  p4.appendChild(
    svgEl("line", {
      x1: 0,
      y1: 3,
      x2: 8,
      y2: 3,
      stroke: "var(--bg-surface)",
      "stroke-width": 1.5,
      "stroke-opacity": 0.35,
    })
  );
  defs.appendChild(p4);

  return defs;
}

function patternUrlForSeries(series) {
  if (series === "T1") return "url(#pat-t1)";
  if (series === "T2") return "url(#pat-t2)";
  if (series === "T3") return "url(#pat-t3)";
  return "url(#pat-other)";
}

function renderHorizontalBars(container, items, hintText) {
  container.innerHTML = "";
  const readout = document.createElement("div");
  readout.className = "chart-readout";
  readout.setAttribute("aria-live", "polite");
  readout.textContent = hintText;
  container.appendChild(readout);

  const width = 860;
  const rowH = 38;
  const labelW = 250;
  const barMaxW = 390;
  const height = items.length * rowH + 16;
  const maxSats = Math.max(1, ...items.map((i) => i.sats));

  const svg = svgEl("svg", {
    viewBox: `0 0 ${width} ${height}`,
    class: "chart-svg",
    role: "list",
    "aria-label": container.getAttribute("data-aria-label") || "Exposure bar chart",
  });
  svg.appendChild(buildPatternDefs());

  items.forEach((item, idx) => {
    const y = 10 + idx * rowH;
    const barW = item.sats > 0 ? Math.max(4, (item.sats / maxSats) * barMaxW) : 2;
    const g = svgEl("g", {
      class: "chart-bar-group",
      tabindex: "0",
      role: "listitem",
      "aria-label": `${item.label} [${item.series}]: ${item.btc_fmt} BTC (${item.pct_fmt}%), ${item.outputs_fmt} outputs`,
    });

    const label = svgEl("text", {
      x: 4,
      y: y + 19,
      fill: "var(--text-primary)",
      "font-size": "12.5",
      "font-family": "var(--font-mono)",
      "font-weight": "600",
    });
    label.textContent = item.label;
    g.appendChild(label);

    g.appendChild(
      svgEl("rect", {
        x: labelW,
        y: y + 4,
        width: barMaxW,
        height: 22,
        rx: 3,
        fill: "var(--bg-surface)",
        stroke: "var(--border-color)",
      })
    );

    g.appendChild(
      svgEl("rect", {
        class: "bar-focus-target",
        x: labelW,
        y: y + 4,
        width: barW.toFixed(1),
        height: 22,
        rx: 3,
        fill: patternUrlForSeries(item.series),
      })
    );

    const valText = svgEl("text", {
      x: labelW + barMaxW + 10,
      y: y + 19,
      fill: "var(--text-primary)",
      "font-size": "12",
      "font-family": "var(--font-mono)",
    });
    valText.textContent = `${item.btc_fmt} BTC (${item.pct_fmt}%)`;
    g.appendChild(valText);

    const updateReadout = () => {
      readout.textContent = `${item.label} [${item.series}] — ${item.btc_fmt} BTC · ${item.sats_fmt} sats · ${item.outputs_fmt} outputs (${item.pct_fmt}%)`;
    };
    g.addEventListener("focus", updateReadout);
    g.addEventListener("mouseenter", updateReadout);

    svg.appendChild(g);
  });

  container.appendChild(svg);
}

function renderStackedYears(container, years, hintText) {
  container.innerHTML = "";
  const readout = document.createElement("div");
  readout.className = "chart-readout";
  readout.setAttribute("aria-live", "polite");
  readout.textContent = hintText;
  container.appendChild(readout);

  const width = 760;
  const rowH = 38;
  const labelW = 90;
  const barMaxW = 490;
  const height = years.length * rowH + 34;
  const maxYearSats = Math.max(
    1,
    ...years.map((y) => y.t1_sats + y.t2_sats + y.t3_sats)
  );

  const svg = svgEl("svg", {
    viewBox: `0 0 ${width} ${height}`,
    class: "chart-svg",
    role: "list",
    "aria-label": container.getAttribute("data-aria-label") || "Creation year stacked bar chart",
  });
  svg.appendChild(buildPatternDefs());

  // Direct inline legend with pattern swatches
  const legendItems = [
    { key: "T1", text: "T1 (diagonal)" },
    { key: "T2", text: "T2 (dotted)" },
    { key: "T3", text: "T3 (vertical)" },
  ];
  legendItems.forEach((leg, i) => {
    const lx = labelW + i * 155;
    svg.appendChild(
      svgEl("rect", {
        x: lx,
        y: 4,
        width: 16,
        height: 12,
        rx: 2,
        fill: patternUrlForSeries(leg.key),
      })
    );
    const lt = svgEl("text", {
      x: lx + 22,
      y: 14,
      fill: "var(--text-secondary)",
      "font-size": "11.5",
      "font-family": "var(--font-mono)",
    });
    lt.textContent = leg.text;
    svg.appendChild(lt);
  });

  years.forEach((yr, idx) => {
    const y = 26 + idx * rowH;
    const total = yr.t1_sats + yr.t2_sats + yr.t3_sats;
    const w1 = (yr.t1_sats / maxYearSats) * barMaxW;
    const w2 = (yr.t2_sats / maxYearSats) * barMaxW;
    const w3 = (yr.t3_sats / maxYearSats) * barMaxW;

    const g = svgEl("g", {
      class: "chart-bar-group",
      tabindex: "0",
      role: "listitem",
      "aria-label": `${yr.year}: T1 ${yr.t1_btc_fmt} BTC, T2 ${yr.t2_btc_fmt} BTC, T3 ${yr.t3_btc_fmt} BTC`,
    });

    const lbl = svgEl("text", {
      x: 4,
      y: y + 19,
      fill: "var(--text-primary)",
      "font-size": "13",
      "font-family": "var(--font-mono)",
      "font-weight": "700",
    });
    lbl.textContent = yr.year;
    g.appendChild(lbl);

    g.appendChild(
      svgEl("rect", {
        class: "bar-focus-target",
        x: labelW,
        y: y + 4,
        width: barMaxW,
        height: 22,
        rx: 3,
        fill: "var(--bg-surface)",
        stroke: "var(--border-color)",
      })
    );

    let cursorX = labelW;
    for (const [segW, ser] of [
      [w1, "T1"],
      [w2, "T2"],
      [w3, "T3"],
    ]) {
      if (segW > 0.5) {
        g.appendChild(
          svgEl("rect", {
            x: cursorX.toFixed(1),
            y: y + 4,
            width: segW.toFixed(1),
            height: 22,
            fill: patternUrlForSeries(ser),
          })
        );
        cursorX += segW;
      }
    }

    const totText = svgEl("text", {
      x: labelW + barMaxW + 10,
      y: y + 19,
      fill: "var(--text-primary)",
      "font-size": "12",
      "font-family": "var(--font-mono)",
    });
    totText.textContent =
      total > 0 ? `T1: ${yr.t1_btc_fmt} BTC` : "0.00 BTC";
    g.appendChild(totText);

    const updateReadout = () => {
      readout.textContent = `${yr.year} — T1: ${yr.t1_btc_fmt} BTC · T2: ${yr.t2_btc_fmt} BTC · T3: ${yr.t3_btc_fmt} BTC`;
    };
    g.addEventListener("focus", updateReadout);
    g.addEventListener("mouseenter", updateReadout);
    svg.appendChild(g);
  });

  container.appendChild(svg);
}

function renderHistoryLine(container, historyPoints, hintText) {
  if (!historyPoints || historyPoints.length < 2) {
    return;
  }
  container.innerHTML = "";
  const readout = document.createElement("div");
  readout.className = "chart-readout";
  readout.setAttribute("aria-live", "polite");
  readout.textContent = hintText;
  container.appendChild(readout);

  const width = 760;
  const height = 210;
  const padL = 70;
  const padR = 40;
  const padT = 24;
  const padB = 38;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const minH = Math.min(...historyPoints.map((p) => p.height));
  const maxH = Math.max(minH + 1, ...historyPoints.map((p) => p.height));
  const maxBp = Math.max(1000, ...historyPoints.map((p) => p.basis_points));

  const svg = svgEl("svg", {
    viewBox: `0 0 ${width} ${height}`,
    class: "chart-svg",
    role: "list",
    "aria-label": "Historical T1 exposure share line chart",
  });

  svg.appendChild(
    svgEl("rect", {
      x: padL,
      y: padT,
      width: plotW,
      height: plotH,
      fill: "var(--bg-surface)",
      stroke: "var(--border-color)",
    })
  );

  const coords = historyPoints.map((pt) => {
    const x = padL + ((pt.height - minH) / (maxH - minH)) * plotW;
    const y = padT + plotH - (pt.basis_points / maxBp) * plotH;
    return { x, y, pt };
  });

  const polyPoints = coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");
  svg.appendChild(
    svgEl("polyline", {
      points: polyPoints,
      fill: "none",
      stroke: "var(--cat-t1)",
      "stroke-width": 2.5,
    })
  );

  coords.forEach(({ x, y, pt }) => {
    const g = svgEl("g", {
      class: "chart-bar-group",
      tabindex: "0",
      role: "listitem",
      "aria-label": `Block ${pt.height_fmt}: T1 share ${pt.pct_fmt}%`,
    });
    g.appendChild(
      svgEl("circle", {
        cx: x.toFixed(1),
        cy: y.toFixed(1),
        r: 5,
        fill: "var(--cat-t1)",
        stroke: "var(--bg-surface)",
        "stroke-width": 2,
      })
    );
    const lbl = svgEl("text", {
      x: x.toFixed(1),
      y: (y - 10).toFixed(1),
      "text-anchor": "middle",
      fill: "var(--text-primary)",
      "font-size": "11.5",
      "font-family": "var(--font-mono)",
    });
    lbl.textContent = `${pt.pct_fmt}%`;
    g.appendChild(lbl);

    const update = () => {
      readout.textContent = `Block ${pt.height_fmt} (${pt.short_hash}) — T1 share: ${pt.pct_fmt}%`;
    };
    g.addEventListener("focus", update);
    g.addEventListener("mouseenter", update);
    svg.appendChild(g);
  });

  container.appendChild(svg);
}

function initCharts() {
  const payloadEl = document.getElementById("exposure-payload");
  if (!payloadEl) return;
  let payload;
  try {
    payload = JSON.parse(payloadEl.textContent);
  } catch {
    return;
  }

  const tierBox = document.querySelector('[data-chart="tier"]');
  if (tierBox && payload.tiers) {
    renderHorizontalBars(tierBox, payload.tiers, payload.focus_hint);
  }

  const classBox = document.querySelector('[data-chart="class"]');
  if (classBox && payload.classes) {
    renderHorizontalBars(classBox, payload.classes, payload.focus_hint);
  }

  const yearBox = document.querySelector('[data-chart="year"]');
  if (yearBox && payload.years) {
    renderStackedYears(yearBox, payload.years, payload.focus_hint);
  }

  const histBox = document.querySelector('[data-chart="history"]');
  if (histBox && payload.history && payload.history.length >= 2) {
    renderHistoryLine(histBox, payload.history, payload.focus_hint);
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initCharts);
} else {
  initCharts();
}
