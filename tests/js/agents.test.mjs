// Unit tests for the Red / Blue / Analyst view helpers and the new API helpers.

import assert from "node:assert/strict";
import { test } from "node:test";

import { setLang } from "../../src/argus/web/static/js/i18n.js";

import { applyPatch, buildFilters, buildScanRequest, describeError, parseGlobList, runAgents } from "../../src/argus/web/static/js/api.js";
import { agentCounts, agentItems, shannonText, warningTexts } from "../../src/argus/web/static/js/agents_model.js";

// These assertions check the Russian texts; i18n.test.mjs covers English and the switch.
setLang("ru");

const REPORT = {
  hypotheses: [
    { id: "HYP-1", fingerprint: "f".repeat(64), vector: "sql_injection", title: "SQL", file_path: "app/v.py",
      line_start: 9, evidence: "conn.execute(...)", severity: "high", source: "red-heuristic", cwe: "CWE-89" },
    { id: "HYP-2", vector: "evil<script>", severity: "nope", line_start: -1 },
  ],
  patches: [{ id: "PATCH-1", diff: "-a\n+b\n", description: "param", risks: ["driver"], source: "blue-template", lines_changed: 2 }],
  verdicts: [
    { hypothesis_id: "HYP-1", verdict: "confirmed", patch_id: "PATCH-1", patch_assessment: "accept", reasons: ["ok"] },
    { hypothesis_id: "HYP-2", verdict: "<img>", patch_assessment: "???" },
  ],
};

test("agentItems joins hypotheses, verdicts and patches safely", () => {
  const [a, b] = agentItems(REPORT);
  assert.equal(a.patch.id, "PATCH-1");
  assert.equal(a.verdict, "confirmed");
  assert.equal(a.vectorLabel, "SQL-инъекция");
  assert.equal(b.severity, "info");
  assert.equal(b.verdict, "needs_review");
  assert.equal(b.assessment, "no_patch");
  assert.equal(b.line, 1);
  assert.equal(b.patch, null);
  assert.deepEqual(agentItems(null), []);
  assert.deepEqual(agentCounts([a, b]), { total: 2, confirmed: 1, false_positive: 0, needs_review: 1, patches: 1 });
});

test("warnings and SHANNON texts", () => {
  assert.deepEqual(warningTexts([{ level: "warning", message: "cut" }, { level: "info", message: "x" }, null]), ["cut"]);
  assert.match(shannonText({ configured: false }), /не настроен/);
  assert.match(shannonText({ configured: true, run_enabled: true }), /ручного запуска/);
});

test("filters are parsed and only sent when set", () => {
  assert.deepEqual(parseGlobList(" dist/**, *.min.js\n\n legacy ,"), ["dist/**", "*.min.js", "legacy"]);
  assert.equal(buildFilters("", " "), null);
  assert.deepEqual(buildFilters("a", ""), { exclude: ["a"], include: [] });
  assert.deepEqual(Object.keys(buildScanRequest("/x", false, false)), ["path", "format", "llm"]);
  assert.deepEqual(buildScanRequest("/x", false, false, { exclude: ["a"], include: [] }).filters, { exclude: ["a"], include: [] });
});

test("apply sends confirm and the panel header", async () => {
  const calls = [];
  const fake = async (url, init) => {
    calls.push({ url, init });
    return { ok: true, status: 200, json: async () => ({ status: "applied" }) };
  };
  await applyPatch("PATCH-1", fake);
  await runAgents({ path: "/x", llm: false }, fake);
  assert.equal(calls[0].url, "/api/v1/patches/PATCH-1/apply");
  assert.deepEqual(JSON.parse(calls[0].init.body), { confirm: true });
  assert.equal(calls[0].init.headers["X-Argus-Client"], "panel");
  assert.equal(calls[1].url, "/api/v1/agents/runs");
});

test("patch errors get clear messages", () => {
  assert.match(describeError(409, "file changed since the preview; run the agents again"), /Файл изменился/);
  assert.match(describeError(403, "refusing to patch through a symbolic link"), /символическую ссылку/);
  assert.match(describeError(404, "unknown or expired patch; run the agents again"), /Патч не найден/);
  assert.match(describeError(409, "cannot remove a server root"), /ARGUS_API_ALLOWED_ROOTS/);
});
