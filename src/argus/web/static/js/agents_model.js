// Pure helpers for the Red -> Blue -> Analyst view (no DOM access).

import { labelMap, t } from "./i18n.js";
import { SEVERITIES } from "./model.js";

export const VERDICT_LABELS = labelMap("verdict", ["confirmed", "false_positive", "needs_review"]);

export const ASSESSMENT_LABELS = labelMap("assess", ["accept", "needs_review", "reject", "no_patch"]);

export const VECTORS = [
  "sql_injection",
  "command_injection",
  "code_injection",
  "insecure_deserialization",
  "broken_access_control",
  "tls_verification_disabled",
  "debug_enabled",
  "hardcoded_secret",
  "insecure_config",
  "weak_crypto",
  "logic_flaw",
];
export const VECTOR_LABELS = labelMap("vector", VECTORS);

export const SOURCE_LABELS = labelMap("source", ["scanner", "red-heuristic", "red-llm", "blue-template", "blue-llm"]);

const str = (v) => (typeof v === "string" ? v : "");
const list = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === "string") : []);
const label = (labels, key) => (Object.hasOwn(labels, key) ? labels[key] : "");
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
      vectorKey: VECTORS.includes(h.vector) ? `vector.${h.vector}` : "vector.unknown",
      vectorLabel: VECTORS.includes(h.vector) ? VECTOR_LABELS[h.vector] : t("vector.unknown"),
      title: str(h.title),
      description: str(h.description),
      filePath: str(h.file_path),
      line: Number.isInteger(h.line_start) && h.line_start > 0 ? h.line_start : 1,
      evidence: str(h.evidence),
      severity: oneOf(h.severity, SEVERITIES, "info"),
      cwe: str(h.cwe),
      sourceKey: Object.hasOwn(SOURCE_LABELS, h.source) ? `source.${h.source}` : "",
      source: label(SOURCE_LABELS, h.source),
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
            source: label(SOURCE_LABELS, p.source),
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

/** Dictionary key for the SHANNON status line. */
export function shannonKey(status) {
  if (!status || typeof status !== "object") return "shannon.unknown";
  if (status.run_enabled) return "shannon.run";
  if (status.configured) return "shannon.configured";
  return "shannon.none";
}

/** Text for the SHANNON status line in the current language. */
export function shannonText(status) {
  return t(shannonKey(status));
}
