// Browser check: NODE_PATH=$(npm root -g) node tests/browser/check.js [baseUrl] [shotDir]
// Expects the docs/ folder served at baseUrl. Fails on console errors, horizontal
// page scroll, or copy buttons / toggles / tabs that do not work.
const { chromium } = require("playwright");
const base = process.argv[2] || "http://127.0.0.1:8099/";
const shots = process.argv[3] || "docs/img";

(async () => {
  const browser = await chromium.launch();
  const failures = [];
  for (const [w, h] of [[1440, 900], [390, 844], [320, 640], [1920, 1080]]) {
    const ctx = await browser.newContext({ viewport: { width: w, height: h }, reducedMotion: "reduce" });
    await ctx.grantPermissions(["clipboard-read", "clipboard-write"], { origin: new URL(base).origin });
    const page = await ctx.newPage();
    const errors = [];
    page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
    page.on("pageerror", (e) => errors.push(String(e)));
    await page.goto(base, { waitUntil: "networkidle" });
    await page.waitForSelector("#f-panel h3");
    // Reference material sits in closed <details> blocks; open them for the checks below.
    await page.evaluate(() => document.querySelectorAll("details").forEach((d) => (d.open = true)));
    const fail = (msg) => failures.push(`${w}px: ${msg}`);

    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    if (overflow > 0) fail(`horizontal page scroll of ${overflow}px`);

    // Copy button on the finding query
    await page.click("#f-panel .code .btn");
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    if (!clip.startsWith("index=botsv1")) fail("query copy did not reach the clipboard");
    if ((await page.textContent("#f-panel .code .btn")) !== "Copied") fail("copy button gave no feedback");

    // Kill chain stage opens its finding
    await page.click('#spine .stage:has-text("Brute force")');
    if (!(await page.textContent("#f-panel h3")).includes("Finding 3")) fail("kill chain stage did not open finding 3");
    // Added stage expands its source
    await page.click('#spine .stage:has-text("Vulnerability scan")');
    if (await page.isHidden("#add-recon")) fail("added stage did not expand");

    // Keyboard tabs in findings
    await page.focus("#tab-f3");
    await page.keyboard.press("ArrowDown");
    if ((await page.getAttribute("#tab-f4", "aria-selected")) !== "true") fail("arrow key did not move to finding 4");

    // IOC search, defang toggle and copy
    await page.fill("#ioc-q", "imreallynotbatman");
    const rows = await page.$$eval("#ioc-body tr", (r) => r.length);
    if (rows < 3) fail(`IOC search returned ${rows} rows`);
    await page.click("#defang");
    const vals = await page.$$eval("#ioc-body .ioc-val", (n) => n.map((x) => x.textContent));
    if (!vals.some((v) => v.startsWith("hxxp://imreallynotbatman[.]com"))) fail("defang did not rewrite URLs");
    if (!vals.includes("imreallynotbatman[.]com")) fail("defang did not rewrite the domain");
    await page.click("#ioc-body tr:first-child .btn");
    const ioc = await page.evaluate(() => navigator.clipboard.readText());
    if (!ioc.includes("[.]")) fail("IOC copy did not copy the defanged value");
    await page.click("#defang");
    if ((await page.getAttribute("#defang", "aria-checked")) !== "false") fail("defang toggle did not switch off");
    await page.fill("#ioc-q", "");

    // Detection tabs
    await page.click("#rtab-4");
    const panelText = await page.textContent("#rule-panel");
    if (!panelText.includes("Mass timestamp") || !panelText.includes("Not run against data")) fail("rule 4 panel incomplete");
    if ((await page.$$("#rule-panel .code")).length !== 4) fail("rule panel should show four code blocks");

    // Long queries scroll inside their own box
    const right = await page.$eval("#rule-panel .code", (p) => p.getBoundingClientRect().right);
    if (right > w + 1) fail("code box wider than the viewport");

    if (errors.length) fail(`console errors: ${errors.join(" | ")}`);
    if (w === 1440 || w === 390) {
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.waitForTimeout(300);
      await page.screenshot({ path: `${shots}/site-${w}.png` });
      await page.click('#spine .stage:has-text("Brute force")');
      await page.waitForTimeout(300);
      await page.screenshot({ path: `${shots}/finding-${w}.png` });
      await page.locator("#detections").scrollIntoViewIfNeeded();
      await page.evaluate(() => document.querySelector("#detections").scrollIntoView());
      await page.waitForTimeout(300);
      await page.screenshot({ path: `${shots}/detections-${w}.png` });
    }
    await ctx.close();
  }
  await browser.close();
  if (failures.length) { console.error(failures.join("\n")); process.exit(1); }
  console.log("browser checks passed at 1440, 390, 320 and 1920 px");
})();
