#!/usr/bin/env node
// Layout check for the Kraxwire website (Playwright, headless Chromium).
//
//   node scripts/site-layout-check.mjs <base-url> [--shots DIR] [--report FILE]
//
// At 1920/1440/1024/768/390 px wide it loads every page and checks:
//   overflow   document.documentElement.scrollWidth <= window.innerWidth (no sideways scroll)
//   nav        every header link lies inside the viewport and is the element hit at its centre
//              (a link scrolled away inside a hidden-scrollbar strip fails)
//   braces     no "{{" left over from the renderer, in the served HTML or the rendered text
// and on the homepage also:
//   fw-overlap no two text cells of the Firewall mock intersect (text extents, clipped to the
//              cell), and the status dot touches no text
//   fw-fit     every Firewall-mock cell fits its column or is ellipsised
//   alerts     the Alerts-mock toast lies inside its panel (>= 4 px inset)
//   readouts   the hero readouts form at most 2 rows with the same count per row
//   meta       no item of the hero meta line is broken across lines or left alone on a line
//   mock-text  text in the "closer look" mocks renders at >= 11 px
// Exit code 0 when everything passes, 1 otherwise. --shots saves full-page screenshots
// (the homepage at all five widths, the other pages at 1920 and 390). The JSON report lists
// every check per page and width.
//
// Playwright comes from the playwright MCP install (/usr/lib/node_modules/@playwright/mcp) unless
// it resolves normally.
import { createRequire } from "node:module";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const require = createRequire(import.meta.url);
function loadPlaywright() {
  const candidates = ["playwright", "/usr/lib/node_modules/@playwright/mcp/node_modules/playwright"];
  for (const c of candidates) {
    try {
      return require(c);
    } catch {
      /* next */
    }
  }
  throw new Error("playwright not found (npm i -g @playwright/mcp, or set NODE_PATH)");
}

const args = process.argv.slice(2);
const base = (args.find((a) => !a.startsWith("--")) || "").replace(/\/$/, "");
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
if (!base) {
  console.error("usage: site-layout-check.mjs <base-url> [--shots DIR] [--report FILE]");
  process.exit(2);
}
const shots = opt("--shots");
const reportPath = opt("--report");
if (shots) mkdirSync(shots, { recursive: true });

const WIDTHS = [1920, 1440, 1024, 768, 390];
const PAGES = [
  { name: "index", path: "/" },
  { name: "download", path: "/download" },
  { name: "docs", path: "/docs" },
  { name: "changelog", path: "/changelog" },
  { name: "privacy", path: "/privacy" },
  { name: "404", path: "/no-such-page" },
];
const SHOT_WIDTHS_OTHER = [1920, 390];

// ---- in-page checks (run with page.evaluate) -------------------------------------------------

function commonChecks() {
  const res = [];
  const vw = document.documentElement.clientWidth;
  res.push({
    check: "overflow",
    ok: document.documentElement.scrollWidth <= window.innerWidth,
    detail: `scrollWidth ${document.documentElement.scrollWidth} innerWidth ${window.innerWidth}`,
  });
  const bad = [];
  for (const a of document.querySelectorAll(".site-header .nav a")) {
    const r = a.getBoundingClientRect();
    const inside = r.width > 0 && r.left >= -0.5 && r.right <= vw + 0.5 && r.top >= 0 && r.bottom <= window.innerHeight;
    const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
    if (!inside || !hit || !(hit === a || a.contains(hit))) bad.push(a.textContent.trim());
  }
  res.push({ check: "nav", ok: bad.length === 0, detail: bad.length ? `unreachable: ${bad.join(", ")}` : "all links reachable" });
  const text = document.body.innerText;
  res.push({ check: "braces", ok: !text.includes("{{"), detail: text.includes("{{") ? "rendered text has {{" : "none" });
  return res;
}

function homeChecks() {
  const res = [];
  const inter = (a, b) => a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
  const clip = (r, c) => ({
    left: Math.max(r.left, c.left), right: Math.min(r.right, c.right),
    top: Math.max(r.top, c.top), bottom: Math.min(r.bottom, c.bottom),
  });
  const textRect = (el) => {
    const range = document.createRange();
    range.selectNodeContents(el);
    const rects = [...range.getClientRects()].filter((r) => r.width > 0 && r.height > 0);
    if (!rects.length) return null;
    const u = rects.reduce((u, r) => ({
      left: Math.min(u.left, r.left), right: Math.max(u.right, r.right),
      top: Math.min(u.top, r.top), bottom: Math.max(u.bottom, r.bottom),
    }), { left: Infinity, right: -Infinity, top: Infinity, bottom: -Infinity });
    return clip(u, el.getBoundingClientRect());
  };

  // Firewall mock: the HTML grid (1.1.0) or the SVG of 1.0.x (second showcase figure).
  const fw = document.querySelector(".mock-fw");
  let cells = [], dots = [];
  if (fw) {
    cells = [...fw.querySelectorAll("[data-cell]")].filter((c) => c.offsetParent !== null)
      .map((c) => ({ name: c.textContent.trim(), el: c, r: textRect(c) })).filter((c) => c.r);
    dots = [...fw.querySelectorAll("[data-dot]")].map((d) => d.getBoundingClientRect());
  } else {
    const svg = document.querySelectorAll(".showcase figure svg")[1];
    if (svg) {
      cells = [...svg.querySelectorAll("text")].map((t) => ({ name: t.textContent, el: t, r: t.getBoundingClientRect() }));
      dots = [...svg.querySelectorAll("circle, rect[width='34']")].map((d) => d.getBoundingClientRect());
    }
  }
  const overlaps = [];
  for (let i = 0; i < cells.length; i++) {
    for (let j = i + 1; j < cells.length; j++) {
      if (inter(cells[i].r, cells[j].r)) overlaps.push(`${cells[i].name} × ${cells[j].name}`);
    }
    for (const d of dots) if (inter(cells[i].r, d)) overlaps.push(`${cells[i].name} × status dot`);
  }
  res.push({
    check: "fw-overlap",
    ok: cells.length > 0 && overlaps.length === 0,
    detail: cells.length ? (overlaps.length ? overlaps.join("; ") : `${cells.length} cells, none overlap`) : "firewall mock not found",
  });
  if (fw) {
    const unfit = cells.filter((c) => {
      const cs = getComputedStyle(c.el);
      return c.el.scrollWidth > c.el.clientWidth + 0.5 && cs.textOverflow !== "ellipsis";
    }).map((c) => c.name);
    res.push({ check: "fw-fit", ok: unfit.length === 0, detail: unfit.length ? `cut without ellipsis: ${unfit.join(", ")}` : "every cell fits or is ellipsised" });
  } else {
    res.push({ check: "fw-fit", ok: false, detail: "SVG mock: no column tracks, text is not truncated" });
  }

  // Alerts mock: the toast inside its panel.
  const al = document.querySelector(".mock-alerts");
  let toast, panel;
  if (al) {
    toast = al.querySelector(".mock-toast")?.getBoundingClientRect();
    panel = al.querySelector(".mock-panel")?.getBoundingClientRect();
  } else {
    const svg = document.querySelectorAll(".showcase figure svg")[2];
    if (svg) {
      toast = svg.querySelector("rect[stroke='#22d3ee']")?.getBoundingClientRect();
      panel = svg.querySelector("rect[fill='#111620']")?.getBoundingClientRect();
    }
  }
  if (toast && panel) {
    const inset = Math.min(toast.left - panel.left, panel.right - toast.right, toast.top - panel.top, panel.bottom - toast.bottom);
    res.push({ check: "alerts", ok: inset >= 4, detail: `toast inset ${inset.toFixed(1)} px` });
  } else {
    res.push({ check: "alerts", ok: false, detail: "alerts mock not found" });
  }

  // Hero readouts: <= 2 rows, equal count per row.
  const tops = [...document.querySelectorAll(".readouts li")].map((l) => Math.round(l.getBoundingClientRect().top));
  const rows = {};
  for (const t of tops) rows[t] = (rows[t] || 0) + 1;
  const counts = Object.values(rows);
  res.push({ check: "readouts", ok: counts.length <= 2 && new Set(counts).size === 1, detail: `rows ${counts.join("+")}` });

  // Hero meta line: items never break, no item alone on the last line when the line wraps.
  const meta = document.querySelector(".hero .meta");
  if (meta) {
    const items = meta.tagName === "UL" ? [...meta.children] : null;
    if (items) {
      const broken = items.filter((li) => li.getClientRects().length > 1).map((li) => li.textContent.trim());
      const lineTops = items.map((li) => Math.round(li.getBoundingClientRect().top));
      const perLine = {};
      for (const t of lineTops) perLine[t] = (perLine[t] || 0) + 1;
      const lines = Object.keys(perLine).map(Number).sort((a, b) => a - b);
      const orphan = lines.length > 1 && perLine[lines[lines.length - 1]] === 1 && items.length > 2;
      res.push({ check: "meta", ok: broken.length === 0 && !orphan, detail: `${lines.length} line(s)${broken.length ? `, broken: ${broken.join(", ")}` : ""}${orphan ? ", last item alone" : ""}` });
    } else {
      const link = meta.querySelector("a");
      const lr = link?.getBoundingClientRect();
      const mr = meta.getBoundingClientRect();
      const orphan = lr && Math.abs(lr.left - mr.left) < 2 && lr.top > mr.top + 2;
      res.push({ check: "meta", ok: !orphan, detail: orphan ? `"${link.textContent}" alone on the last line` : "ok" });
    }
  }

  // Mock text size in the "closer look" figures (SVG text scales with its viewBox).
  const small = [];
  for (const fig of document.querySelectorAll(".showcase figure")) {
    for (const svg of fig.querySelectorAll("svg")) {
      const vb = svg.viewBox.baseVal;
      const scale = vb && vb.width ? svg.getBoundingClientRect().width / vb.width : 1;
      for (const t of svg.querySelectorAll("text")) {
        const px = parseFloat(getComputedStyle(t).fontSize) * scale;
        if (px < 11) small.push(`${t.textContent.slice(0, 24)} ${px.toFixed(1)}px`);
      }
    }
    for (const el of fig.querySelectorAll("[data-cell], .mock-text, .mock-toast *, .mock-legend *")) {
      const px = parseFloat(getComputedStyle(el).fontSize);
      if (el.textContent.trim() && px < 11) small.push(`${el.textContent.trim().slice(0, 24)} ${px}px`);
    }
  }
  res.push({ check: "mock-text", ok: small.length === 0, detail: small.length ? `${small.length} below 11 px, e.g. ${small.slice(0, 3).join("; ")}` : "all >= 11 px" });
  return res;
}

// ---- runner ------------------------------------------------------------------------------------

const { chromium } = loadPlaywright();
const browser = await chromium.launch();
const ctx = await browser.newContext({ deviceScaleFactor: 1 });
const page = await ctx.newPage();
const report = { base, when: new Date().toISOString(), results: [] };
let failures = 0;

for (const p of PAGES) {
  // The raw HTML too: a "{{" in an attribute never shows in innerText.
  const resp = await page.request.get(base + p.path);
  const raw = await resp.text();
  const rawBraces = raw.includes("{{");
  for (const w of WIDTHS) {
    await page.setViewportSize({ width: w, height: 900 });
    await page.goto(base + p.path, { waitUntil: "networkidle" });
    await page.evaluate(() => document.fonts.ready);
    // download.js/site.js fill version lines from /api/v1/*: let them land before measuring.
    await page.waitForLoadState("networkidle");
    await page.waitForTimeout(400);
    let checks = await page.evaluate(commonChecks);
    checks.push({ check: "braces-raw", ok: !rawBraces, detail: rawBraces ? "served HTML has {{" : "none" });
    if (p.name === "index") checks = checks.concat(await page.evaluate(homeChecks));
    for (const c of checks) {
      report.results.push({ page: p.name, width: w, ...c });
      if (!c.ok) failures++;
      console.log(`${c.ok ? "PASS" : "FAIL"}  ${p.name.padEnd(9)} ${String(w).padStart(4)}  ${c.check.padEnd(10)} ${c.detail}`);
    }
    if (shots && (p.name === "index" || SHOT_WIDTHS_OTHER.includes(w))) {
      await page.screenshot({ path: join(shots, `${p.name}-${w}.png`), fullPage: true });
    }
  }
}
await browser.close();
report.failures = failures;
if (reportPath) writeFileSync(reportPath, JSON.stringify(report, null, 2) + "\n");
console.log(failures ? `\n${failures} check(s) failed` : "\nall checks passed");
process.exit(failures ? 1 : 0);
