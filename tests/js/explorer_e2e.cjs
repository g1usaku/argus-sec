// Browser check of the folder access block (Playwright + Chromium).
// Usage: node explorer_e2e.cjs <base_url> <workspace_dir> [screenshot.png]
// Grants access to <workspace_dir> from the UI, browses it, creates folders on
// disk while the server runs and checks they appear, then scans a project.
// Prints one JSON object with observations; tests/test_web.py asserts on it.
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require("playwright");

const rowNames = (page) => page.$$eval("#explorer-list .folder-name", (els) => els.map((e) => e.textContent));

async function waitForRow(page, name) {
  await page.waitForFunction(
    (n) => [...document.querySelectorAll("#explorer-list .folder-name")].some((e) => e.textContent === n),
    name,
  );
}

async function main() {
  const [baseUrl, workspace, screenshot] = process.argv.slice(2);
  const projects = path.join(workspace, "projects");
  const out = { consoleErrors: [] };
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ viewport: { width: 1200, height: 1000 } });
    page.on("console", (msg) => { if (msg.type() === "error") out.consoleErrors.push(msg.text()); });
    page.on("pageerror", (err) => out.consoleErrors.push(String(err)));
    // These checks read the Russian texts; panel_e2e.cjs covers the EN default and the switch.
    await page.addInitScript(() => {
      if (!localStorage.getItem("argus_lang")) localStorage.setItem("argus_lang", "ru");
    });

    await page.goto(`${baseUrl}/ui/`);
    await page.waitForSelector("#access-banner:not([hidden]) .suggestion");
    out.bannerTitle = await page.textContent("#access-banner-title");
    out.suggestionLabels = await page.$$eval(".suggestion-label", (els) => els.map((e) => e.textContent));
    out.stateFile = await page.textContent("#state-file");

    // Grant access to a custom folder: the explorer opens it right away.
    await page.fill("#custom-root", workspace);
    await page.click("#custom-root-add");
    await page.waitForFunction((p) => document.getElementById("explorer-current").textContent === p, workspace);
    out.accessMessage = await page.textContent("#access-message");
    out.bannerHiddenAfterGrant = await page.isHidden("#access-banner");
    out.rootSources = await page.$$eval("#roots-list .root-source", (els) => els.map((e) => e.textContent));
    out.workspaceRows = await rowNames(page);
    await page.click("#lang-en");
    out.rootSourcesEn = await page.$$eval("#roots-list .root-source", (els) => els.map((e) => e.textContent));
    out.explorerStatusEn = await page.textContent("#explorer-status");
    out.workspaceRowsEn = await rowNames(page);
    await page.click("#lang-ru");

    // Navigate into "projects".
    await page.click("#explorer-list .folder-open[title$='projects']");
    await page.waitForFunction((p) => document.getElementById("explorer-current").textContent === p, projects);
    out.crumbs = await page.$$eval("#breadcrumbs .crumb", (els) => els.map((e) => e.textContent));
    out.projectRowsBefore = await rowNames(page);

    // A project appears on disk while the server is running: focus brings it in.
    fs.mkdirSync(path.join(projects, "new-project"));
    await page.waitForTimeout(1100);
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await waitForRow(page, "new-project");
    out.rowsAfterFocus = await rowNames(page);

    // ... and the "Обновить список" (Refresh list) button does the same.
    fs.mkdirSync(path.join(projects, "unzipped"));
    await page.click("#explorer-refresh");
    await waitForRow(page, "unzipped");
    out.rowsAfterRefresh = await rowNames(page);

    await page.fill("#explorer-filter", "NEW");
    out.rowsFiltered = await rowNames(page);
    await page.fill("#explorer-filter", "");

    // Pick a project and scan it with one click.
    await page.click("#explorer-list .folder-scan[aria-label$='my-app']");
    await page.waitForFunction(() => document.getElementById("scan-message").dataset.kind === "ok"
      && document.getElementById("results-meta").textContent.includes("my-app"));
    out.scanPath = await page.inputValue("#scan-path");
    out.scanMessage = await page.textContent("#scan-message");
    if (screenshot) {
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: screenshot, fullPage: true });
    }

    // Up goes back to the workspace; going above the root is not offered.
    await page.click("#explorer-up");
    await page.waitForFunction((p) => document.getElementById("explorer-current").textContent === p, workspace);
    await page.click("#explorer-up");
    await page.waitForFunction(() => document.getElementById("explorer-up").disabled);
    out.rootLevelRows = await rowNames(page);

    // Reload: no banner (access already granted), last folder restored from state.json.
    await page.click("#explorer-list .folder-open[title$='workspace']");
    await page.waitForFunction((p) => document.getElementById("explorer-current").textContent === p, workspace);
    await page.waitForTimeout(300); // let the fire-and-forget settings save land
    await page.reload();
    await page.waitForFunction((p) => document.getElementById("explorer-current").textContent === p, workspace);
    out.bannerHiddenAfterReload = await page.isHidden("#access-banner");
  } finally {
    await browser.close();
  }
  process.stdout.write(JSON.stringify(out));
}

main().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err));
  process.exit(1);
});
