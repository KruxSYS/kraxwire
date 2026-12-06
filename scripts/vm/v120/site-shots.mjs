// Kraxwire 1.2.0 site screenshots: home (hero), gallery, docs "How the firewall works", at 1920 and 390.
import { createRequire } from "node:module";
const { chromium } = createRequire(import.meta.url)("/usr/lib/node_modules/@playwright/mcp/node_modules/playwright");
const [base, out] = process.argv.slice(2);
const b = await chromium.launch();
for (const w of [1920, 390]) {
  const p = await b.newPage({ viewport: { width: w, height: w > 500 ? 1080 : 844 } });
  await p.goto(base + "/", { waitUntil: "networkidle" });
  await p.screenshot({ path: `${out}/home-hero-${w}.png` });
  const facts = await p.evaluate(() => ({
    driver: document.body.innerText.includes("DRIVER"),
    heroImg: document.querySelector(".hero figure img")?.currentSrc,
    heroLoaded: document.querySelector(".hero figure img")?.naturalWidth,
    readouts: document.querySelectorAll(".readouts li").length,
    gallery: document.querySelectorAll("#screenshots figure img").length,
  }));
  console.log(w, JSON.stringify(facts));
  const g = await p.$("#screenshots");
  await g.scrollIntoViewIfNeeded();
  await p.evaluate(() => Promise.all([...document.querySelectorAll("#screenshots img")].map((i) => (i.loading = "eager", i.decode().catch(() => null)))));
  await g.screenshot({ path: `${out}/gallery-${w}.png` });
  await p.goto(base + "/docs#how-it-works", { waitUntil: "networkidle" });
  const h = await p.$("#how-it-works");
  await h.scrollIntoViewIfNeeded();
  await p.screenshot({ path: `${out}/docs-how-it-works-${w}.png` });
  await p.close();
}
await b.close();
