// Pure helpers for the Red -> Blue -> Analyst view (no DOM access).

import { SEVERITIES } from "./model.js";

export const VERDICT_LABELS = {
  confirmed: "подтверждено",
  false_positive: "ложное срабатывание",
  needs_review: "нужна проверка",
};

export const ASSESSMENT_LABELS = {
  accept: "патч можно применять",
  needs_review: "патч требует ревью",
  reject: "патч отклонён",
  no_patch: "нет безопасного шаблона патча",
};

export const VECTOR_LABELS = {
  sql_injection: "SQL-инъекция",
  command_injection: "инъекция команд",
  code_injection: "выполнение кода",
  insecure_deserialization: "небезопасная десериализация",
  broken_access_control: "контроль доступа",
  tls_verification_disabled: "TLS без проверки",
  debug_enabled: "режим отладки",
  hardcoded_secret: "секрет в коде",
  insecure_config: "небезопасная конфигурация",
  weak_crypto: "слабая криптография",
  logic_flaw: "логическая ошибка",
};

export const SOURCE_LABELS = {
  scanner: "сканер",
  "red-heuristic": "Red: эвристика",
  "red-llm": "Red: LLM",
  "blue-template": "Blue: шаблон",
  "blue-llm": "Blue: LLM",
};

const str = (v) => (typeof v === "string" ? v : "");
const list = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === "string") : []);
const oneOf = (v, allowed, fallback) => (allowed.includes(v) ? v : fallback);

/** Join hypotheses with their verdicts and patches; unknown values fall back to safe ones. */
export function agentItems(report) {
  const r = report && typeof report === "object" ? report : {};
  const verdicts = new Map((Array.isArray(r.verdicts) ? r.verdicts : []).map((v) => [v?.hypothesis_id, v]));
  const patches = new Map((Array.isArray(r.patches) ? r.patches : []).map((p) => [p?.id, p]));
  const items = [];
  for (const h of Array.isArray(r.hypotheses) ? r.hypotheses : []) {
    if (!h || typeof h !== "object") continue;
    const v = verdicts.get(h.id) ?? {};
    const p = v.patch_id ? patches.get(v.patch_id) : null;
    items.push({
      id: str(h.id),
      fingerprint: str(h.fingerprint),
      vector: str(h.vector),
      vectorLabel: VECTOR_LABELS[h.vector] ?? "риск",
      title: str(h.title) || "Без названия",
      description: str(h.description),
      filePath: str(h.file_path),
      line: Number.isInteger(h.line_start) && h.line_start > 0 ? h.line_start : 1,
      evidence: str(h.evidence),
      severity: oneOf(h.severity, SEVERITIES, "info"),
      cwe: str(h.cwe),
      source: SOURCE_LABELS[h.source] ?? "",
      verdict: oneOf(v.verdict, Object.keys(VERDICT_LABELS), "needs_review"),
      reasons: list(v.reasons),
      testContext: v.test_context === true,
      fromMemory: v.from_memory === true,
      assessment: oneOf(v.patch_assessment, Object.keys(ASSESSMENT_LABELS), "no_patch"),
      patchReasons: list(v.patch_reasons),
      patch: p
        ? {
            id: str(p.id),
            diff: str(p.diff),
            description: str(p.description),
            risks: list(p.risks),
            source: SOURCE_LABELS[p.source] ?? "",
            linesChanged: Number.isInteger(p.lines_changed) ? p.lines_changed : 0,
          }
        : null,
    });
  }
  return items;
}

/** Counts for the header line. */
export function agentCounts(items) {
  const counts = { total: items.length, confirmed: 0, false_positive: 0, needs_review: 0, patches: 0 };
  for (const item of items) {
    counts[item.verdict] += 1;
    if (item.patch) counts.patches += 1;
  }
  return counts;
}

/** Only real "incomplete result" warnings, as plain strings. */
export function warningTexts(warnings) {
  return (Array.isArray(warnings) ? warnings : [])
    .filter((w) => w && typeof w === "object" && w.level !== "info" && typeof w.message === "string")
    .map((w) => w.message);
}

/** Text for the SHANNON status line. */
export function shannonText(status) {
  if (!status || typeof status !== "object") return "SHANNON: статус неизвестен.";
  if (status.run_enabled) return "SHANNON: доступен для ручного запуска против локальных тестовых целей.";
  if (status.configured) return "SHANNON: найден, но запуск выключен или нет Docker. Базовый ARGUS работает как обычно.";
  return "SHANNON: не настроен (необязательно). Базовый ARGUS и агенты работают без него.";
}
