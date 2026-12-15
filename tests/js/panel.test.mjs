// Unit tests for the panel's pure JS logic: `node --test tests/js/`.
// Run from pytest by tests/test_web.py (skipped when Node.js is missing).

import assert from "node:assert/strict";
import { test } from "node:test";

import { setLang } from "../../src/argus/web/static/js/i18n.js";

import {
  ApiError,
  CLIENT_HEADERS,
  NETWORK_ERROR,
  addRoot,
  browseFolder,
  browseUrl,
  buildScanRequest,
  describeError,
  requestJson,
  removeRoot,
  runScan,
  saveSettings,
  updateLlm,
  validatePath,
} from "../../src/argus/web/static/js/api.js";
import {
  filterEntries,
  formatModified,
  normalizeListing,
  normalizeRoots,
  pluralFolders,
  shouldAutoRefresh,
} from "../../src/argus/web/static/js/folders.js";
import { llmView } from "../../src/argus/web/static/js/llm.js";
import { isSafeAttribute } from "../../src/argus/web/static/js/dom.js";
import { reportBaseName, reportJsonText } from "../../src/argus/web/static/js/export.js";
import {
  filterFindings,
  locationLabel,
  normalizeFinding,
  skippedByReason,
  summaryModel,
} from "../../src/argus/web/static/js/model.js";

// These assertions check the Russian texts; i18n.test.mjs covers English and the switch.
setLang("ru");

const RAW = [
  { id: "a", severity: "high", category: "secret", title: "Token", file_path: "app/x.py",
    line_start: 3, line_end: 3, snippet: "TOKEN = '****'", masked_secret: "ab****yz", verified: true,
    rule_id: "github-token", recommendation: "Rotate" },
  { id: "b", severity: "low", category: "config", title: "Debug on", file_path: ".env",
    line_start: 1, line_end: 2, snippet: "DEBUG=true", rule_id: "debug-enabled" },
  { id: "c", severity: "evil<script>", category: "???", title: "", file_path: "z.js", line_start: -4 },
];

test("buildScanRequest never asks for LLM unless the server allows it", () => {
  assert.deepEqual(buildScanRequest("  /src  ", true, false), { path: "/src", format: "both", llm: false });
  assert.deepEqual(buildScanRequest("/src", true, true), { path: "/src", format: "both", llm: true });
  assert.equal(buildScanRequest("/src", false, true).llm, false);
});

test("validatePath mirrors the server's rules", () => {
  assert.match(validatePath("   "), /Укажите/);
  assert.match(validatePath("a\u0000b"), /NUL/);
  assert.match(validatePath("x".repeat(11), 10), /10/);
  assert.equal(validatePath("/ok"), null);
});

test("describeError covers every documented status and connection loss", () => {
  assert.match(describeError(NETWORK_ERROR), /Нет связи/);
  assert.match(describeError(403, "path is outside the directories this server may scan"), /ARGUS_API_ALLOWED_ROOTS/);
  assert.match(describeError(403, "LLM mode is disabled on this server"), /Использовать LLM-агентов/);
  assert.match(describeError(404, "path does not exist"), /не найдена/);
  assert.match(describeError(422, [{ loc: ["body", "path"], msg: "String should have at least 1 character" }]), /at least 1/);
  assert.match(describeError(429, "another scan is running"), /другое сканирование/);
  assert.match(describeError(503, "x"), /LLM-провайдер/);
  assert.match(describeError(500, "internal error"), /Внутренняя/);
  assert.match(describeError(400, "limits.max_files may not exceed"), /Лимит/);
  assert.match(describeError(418), /418/);
});

function fakeFetch(status, body, { throws = false, invalidJson = false } = {}) {
  const calls = [];
  const impl = async (url, init) => {
    calls.push({ url, init });
    if (throws) throw new TypeError("Failed to fetch");
    return {
      ok: status >= 200 && status < 300,
      status,
      json: async () => {
        if (invalidJson) throw new SyntaxError("bad json");
        return body;
      },
    };
  };
  return { impl, calls };
}

test("runScan posts JSON to /scans and returns the body", async () => {
  const { impl, calls } = fakeFetch(200, { summary: { findings_total: 0 } });
  const body = await runScan(buildScanRequest("/r", false, false), impl);
  assert.equal(body.summary.findings_total, 0);
  assert.equal(calls[0].url, "/scans");
  assert.equal(calls[0].init.method, "POST");
  assert.equal(calls[0].init.headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(calls[0].init.body), { path: "/r", format: "both", llm: false });
});

test("requestJson maps HTTP errors and network failures to ApiError", async () => {
  await assert.rejects(requestJson("/scans", {}, fakeFetch(429, { detail: "another scan is running; retry later" }).impl),
    (e) => e instanceof ApiError && e.status === 429 && /другое/.test(e.message));
  await assert.rejects(requestJson("/scans", {}, fakeFetch(0, null, { throws: true }).impl),
    (e) => e instanceof ApiError && e.status === NETWORK_ERROR);
  await assert.rejects(requestJson("/scans", {}, fakeFetch(502, null, { invalidJson: true }).impl),
    (e) => e instanceof ApiError && e.status === 502);
  await assert.rejects(requestJson("/health", {}, fakeFetch(200, null, { invalidJson: true }).impl),
    (e) => e instanceof ApiError && /некорректный/.test(e.message));
});

test("normalizeFinding keeps only known enum values", () => {
  const [a, , c] = RAW.map(normalizeFinding);
  assert.equal(a.maskedSecret, "ab****yz");
  assert.equal(a.verified, true);
  assert.equal(c.severity, "info");
  assert.equal(c.category, "logic");
  assert.equal(c.lineStart, 1);
  assert.equal(c.title, "Без названия");
});

test("filterFindings applies severity, category and text query", () => {
  const all = RAW.map(normalizeFinding);
  const every = { severities: new Set(["critical", "high", "medium", "low", "info"]), categories: new Set(["secret", "config", "logic"]) };
  assert.equal(filterFindings(all, every).length, 3);
  assert.deepEqual(filterFindings(all, { ...every, severities: new Set(["high"]) }).map((f) => f.id), ["a"]);
  assert.deepEqual(filterFindings(all, { ...every, categories: new Set(["config"]) }).map((f) => f.id), ["b"]);
  assert.deepEqual(filterFindings(all, { ...every, query: "  .ENV " }).map((f) => f.id), ["b"]);
  assert.deepEqual(filterFindings(all, { ...every, query: "github-token" }).map((f) => f.id), ["a"]);
});

test("locationLabel shows a single line or a range", () => {
  const [a, b] = RAW.map(normalizeFinding);
  assert.equal(locationLabel(a), "app/x.py:3");
  assert.equal(locationLabel(b), ".env:1–2");
});

test("summaryModel counts severities, categories and verification", () => {
  const m = summaryModel({
    files_collected: 10, files_skipped: 2, findings_total: 4, findings_verified: 1,
    findings_by_severity: { critical: 1, high: 3 }, findings_by_category: { secret: 4 },
    max_severity: "critical", llm_enabled: true,
  });
  assert.deepEqual(m.severities.map((s) => s.count), [1, 3, 0, 0, 0]);
  assert.deepEqual(m.categories.map((s) => s.count), [4, 0, 0]);
  assert.equal(m.verifiedPercent, 25);
  assert.equal(m.unverified, 3);
  assert.equal(m.llmEnabled, true);
  assert.equal(summaryModel(null).total, 0);
});

test("skippedByReason groups and sorts", () => {
  const groups = skippedByReason([{ reason: "binary_file" }, { reason: "symlink" }, { reason: "binary_file" }]);
  assert.deepEqual(groups.map((g) => [g.reason, g.count]), [["binary_file", 2], ["symlink", 1]]);
});

test("export file names are safe", () => {
  assert.equal(reportBaseName("my repo"), "my_repo.argus");
  assert.equal(reportBaseName("../../etc"), "etc.argus");
  assert.equal(reportBaseName(undefined), "scan.argus");
  assert.equal(reportJsonText({ a: 1 }), '{\n  "a": 1\n}\n');
});

test("only inert attributes may be set from data", () => {
  for (const name of ["onclick", "onerror", "href", "src", "style", "srcdoc", "formaction"]) {
    assert.equal(isSafeAttribute(name), false, name);
  }
  assert.equal(isSafeAttribute("data-severity"), true);
});

test("folder access calls send the panel header on every change", async () => {
  let f = fakeFetch(201, { roots: [] });
  await addRoot("  /home/me/code ", f.impl);
  assert.equal(f.calls[0].url, "/api/v1/roots");
  assert.equal(f.calls[0].init.method, "POST");
  assert.equal(f.calls[0].init.headers["X-Argus-Client"], CLIENT_HEADERS["X-Argus-Client"]);
  assert.deepEqual(JSON.parse(f.calls[0].init.body), { path: "/home/me/code" });

  f = fakeFetch(200, { roots: [] });
  await removeRoot("C:\\Users\\me & co", f.impl);
  assert.equal(f.calls[0].init.method, "DELETE");
  assert.equal(f.calls[0].url, "/api/v1/roots?path=C%3A%5CUsers%5Cme+%26+co");
  assert.equal(f.calls[0].init.headers["X-Argus-Client"], "panel");

  f = fakeFetch(200, { settings: {} });
  await saveSettings({ show_hidden: true }, f.impl);
  assert.equal(f.calls[0].init.method, "PUT");
  assert.equal(f.calls[0].init.headers["X-Argus-Client"], "panel");
});

test("browse URLs encode the path and never cache", async () => {
  assert.equal(browseUrl(), "/api/v1/browse");
  assert.equal(browseUrl("/a b/#x"), "/api/v1/browse?path=%2Fa+b%2F%23x");
  assert.equal(browseUrl("/a", true), "/api/v1/browse?path=%2Fa&show_hidden=true");
  const f = fakeFetch(200, { entries: [] });
  await browseFolder("/a", false, f.impl);
  assert.equal(f.calls[0].init.cache, "no-store");
  assert.equal(f.calls[0].init.method, "GET");
});

test("describeError explains folder access failures", () => {
  assert.match(describeError(403, "missing X-Argus-Client header"), /только из панели/);
  assert.match(describeError(403, "folder access from the web panel is disabled (ARGUS_API_ENABLE_UI=0)"), /ARGUS_API_ENABLE_UI/);
  assert.match(describeError(409, "configured on the server"), /задана на сервере/);
  assert.match(describeError(400, "path must be absolute"), /полный путь/);
  assert.match(describeError(500, "cannot save settings to the user state file"), /state\.json/);
  assert.match(describeError(403, "path is outside the directories this server may scan"), /Папки для проверки/);
});

test("filterEntries matches folder names case-insensitively", () => {
  const entries = [{ name: "My-App", path: "/p/My-App" }, { name: "Проекты", path: "/p/Проекты" }, { name: 5, path: "/x" }, null];
  assert.deepEqual(filterEntries(entries, "").map((e) => e.name), ["My-App", "Проекты"]);
  assert.deepEqual(filterEntries(entries, " app ").map((e) => e.name), ["My-App"]);
  assert.deepEqual(filterEntries(entries, "проЕК").map((e) => e.name), ["Проекты"]);
  assert.deepEqual(filterEntries(undefined, "x"), []);
});

test("normalizeRoots and normalizeListing ignore malformed data", () => {
  const roots = normalizeRoots({
    roots: [{ path: "/a", source: "user", available: true, removable: true }, { path: 1 }, { path: "/b", source: "evil" }],
    needs_setup: false, state_file: "/home/me/.argus/state.json",
  });
  assert.deepEqual(roots.roots.map((r) => [r.path, r.source, r.available, r.removable]),
    [["/a", "user", true, true], ["/b", "server", false, false]]);
  assert.equal(roots.stateFile, "/home/me/.argus/state.json");
  assert.equal(normalizeRoots(null).roots.length, 0);

  const listing = normalizeListing({ current_path: "/a/b", parent_path: "/a", breadcrumbs: [{ name: "a", path: "/a" }, {}],
    entries: [{ name: "c", path: "/a/b/c" }], truncated: true });
  assert.equal(listing.current, "/a/b");
  assert.equal(listing.breadcrumbs.length, 1);
  assert.equal(listing.truncated, true);
  assert.equal(normalizeListing({}).current, null);
});

test("folder helpers: dates, plurals, refresh throttling", () => {
  assert.equal(formatModified("nonsense"), "");
  assert.equal(formatModified(null), "");
  assert.match(formatModified("2026-12-14T19:26:40Z"), /2026/);
  assert.equal(pluralFolders(1), "1 папка");
  assert.equal(pluralFolders(3), "3 папки");
  assert.equal(pluralFolders(11), "11 папок");
  assert.equal(pluralFolders(25), "25 папок");
  assert.equal(shouldAutoRefresh(null, 0, false), true);
  assert.equal(shouldAutoRefresh(1000, 1500, false), false);
  assert.equal(shouldAutoRefresh(1000, 2500, false), true);
  assert.equal(shouldAutoRefresh(1000, 9000, true), false);
});

test("updateLlm sends PATCH with the panel header", async () => {
  const f = fakeFetch(200, { enabled: true });
  await updateLlm({ enabled: true }, f.impl);
  assert.equal(f.calls[0].url, "/api/v1/llm");
  assert.equal(f.calls[0].init.method, "PATCH");
  assert.equal(f.calls[0].init.headers["X-Argus-Client"], "panel");
  assert.deepEqual(JSON.parse(f.calls[0].init.body), { enabled: true });
  assert.match(describeError(422, [{ loc: ["body", "api_key"], msg: "Value error, api_key must be 20-512" }]), /Ключ API/);
  assert.match(describeError(503, "secure key storage is unavailable on this machine (no system keyring); set ANTHROPIC_API_KEY"), /ANTHROPIC_API_KEY/);
  assert.match(describeError(503, "the system keyring refused to store the key (KeyringLocked)"), /отказало/);
  assert.match(describeError(503, "LLM provider is not configured on this server"), /LLM-провайдер/);
});

test("llmView: checkbox, header, hint and key block follow the server state", () => {
  const off = llmView({ enabled: false, has_api_key: false, key_source: null, provider_installed: true, secure_storage: true });
  assert.equal(off.checked, false);
  assert.equal(off.disabled, false);
  assert.equal(off.header, "LLM: выключен");
  assert.equal(off.showKeyInput, true);
  assert.match(off.hint, /перезапуск сервера не нужен/);

  const onNoKey = llmView({ enabled: true, has_api_key: false });
  assert.equal(onNoKey.header, "LLM: включен");
  assert.equal(onNoKey.warning, true);
  assert.match(onNoKey.hint, /ключ API не найден/);

  const saved = llmView({ enabled: true, has_api_key: true, key_source: "keyring", key_hint: "…WXYZ",
    provider_installed: false, secure_storage: true, secure_storage_label: "Windows Credential Manager" });
  assert.equal(saved.showKeyInput, false);
  assert.equal(saved.showClear, true);
  assert.match(saved.keyText, /…WXYZ/);
  assert.match(saved.keyText, /Credential Manager/);
  assert.equal(llmView({ enabled: false, has_api_key: true, key_source: "dpapi", key_hint: "…1234" }).showClear, true);

  const noStore = llmView({ enabled: false, has_api_key: false, key_source: null, secure_storage: false });
  assert.equal(noStore.showKeyInput, false);
  assert.match(noStore.hint, /ANTHROPIC_API_KEY/);
  assert.match(llmView({ enabled: false, has_api_key: false, secure_storage: false, legacy_key_dropped: true }).hint, /Старый ключ/);
  assert.match(saved.hint, /pip install/);

  const env = llmView({ enabled: false, has_api_key: true, key_source: "env", key_hint: "…abcd" });
  assert.equal(env.showClear, false);
  assert.match(env.keyText, /окружения/);

  assert.equal(llmView(null).disabled, true);
  assert.equal(llmView({ enabled: true, has_api_key: true }, { busy: true }).disabled, true);
});
