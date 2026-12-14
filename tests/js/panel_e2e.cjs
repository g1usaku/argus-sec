// Browser end-to-end check of the panel (Playwright + Chromium).
// Usage: node panel_e2e.cjs <base_url> <xss_dir> <vulnerable_dir> <outside_dir> [screenshot.png]
// Prints one JSON object with observations; tests/test_web.py asserts on it.
"use strict";

const fs = require("node:fs");
const { chromium } = require("playwright");

async function main() {
  const [baseUrl, xssDir, vulnerableDir, outsideDir, screenshot] = process.argv.slice(2);
  const out = { consoleErrors: [], dialogs: 0 };
  const browser = await chromium.launch();
  try {
    const context = await browser.newContext({ acceptDownloads: true, viewport: { width: 1200, height: 900 } });
    const page = await context.newPage();
    page.on("console", (msg) => { if (msg.type() === "error") out.consoleErrors.push(msg.text()); });
    page.on("pageerror", (err) => out.consoleErrors.push(String(err)));
    page.on("dialog", async (dialog) => { out.dialogs += 1; await dialog.dismiss(); });

    await page.goto(`${baseUrl}/`);
    await page.waitForFunction(() => document.getElementById("status-dot").dataset.state === "online");
    out.statusText = await page.textContent("#status-text");
    out.version = await page.textContent("#status-version");
    out.llmDisabled = await page.isDisabled("#scan-llm");
    out.roots = await page.$$eval("#roots-list button", (els) => els.map((e) => e.textContent));

    // XSS fixture: snippets contain <img onerror> and <script>.
    await page.fill("#scan-path", xssDir);
    await page.click("#scan-run");
    await page.waitForSelector("#findings:not([hidden]) .finding");
    out.xssCards = await page.locator(".finding").count();
    out.xssSnippets = await page.$$eval(".snippet code", (els) => els.map((e) => e.textContent));
    out.injectedElements = await page.$$eval("#finding-list img, #finding-list script", (els) => els.length);
    out.xssFlag = await page.evaluate(() => window.__xss ?? null);
    out.totalCard = await page.textContent(".card-total .card-count");

    // Vulnerable fixture: filters, search, masked secrets, downloads.
    await page.fill("#scan-path", vulnerableDir);
    await page.click("#scan-run");
    await page.waitForFunction(() => document.getElementById("scan-message").dataset.kind === "ok"
      && document.getElementById("results-meta").textContent.includes("vulnerable_app"));
    out.vulnCards = await page.locator(".finding").count();
    out.message = await page.textContent("#scan-message");
    out.pageText = await page.textContent("body");
    await page.uncheck("#filter-category input[value=config]");
    out.afterCategoryFilter = await page.locator(".finding").count();
    await page.check("#filter-category input[value=config]");
    await page.fill("#filter-query", "prod.env");
    out.afterSearch = await page.locator(".finding").count();
    await page.fill("#filter-query", "");
    if (screenshot) await page.screenshot({ path: screenshot, fullPage: true });

    const [jsonDownload] = await Promise.all([page.waitForEvent("download"), page.click("#download-json")]);
    out.jsonName = jsonDownload.suggestedFilename();
    out.jsonFindings = JSON.parse(fs.readFileSync(await jsonDownload.path(), "utf8")).findings.length;
    const [mdDownload] = await Promise.all([page.waitForEvent("download"), page.click("#download-md")]);
    out.mdName = mdDownload.suggestedFilename();
    out.mdStart = fs.readFileSync(await mdDownload.path(), "utf8").slice(0, 7);

    // Path outside ARGUS_API_ALLOWED_ROOTS -> 403 message, button re-enabled.
    // (Chromium logs the expected 403 response as a console error, so snapshot first.)
    out.consoleErrorsBeforeForbidden = [...out.consoleErrors];
    await page.fill("#scan-path", outsideDir);
    await page.click("#scan-run");
    await page.waitForFunction(() => document.getElementById("scan-message").dataset.kind === "error");
    out.forbiddenMessage = await page.textContent("#scan-message");
    out.buttonEnabledAfterError = await page.isEnabled("#scan-run");

    // Empty path is caught in the browser.
    await page.fill("#scan-path", "  ");
    await page.click("#scan-run");
    out.emptyMessage = await page.textContent("#scan-message");
  } finally {
    await browser.close();
  }
  process.stdout.write(JSON.stringify(out));
}

main().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err));
  process.exit(1);
});
