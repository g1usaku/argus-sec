// Pure data helpers shared by the summary and findings views (no DOM access).

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const SEVERITY_LABELS = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const CATEGORIES = ["secret", "config", "logic"];
export const CATEGORY_LABELS = {
  secret: "Секреты",
  config: "Конфигурации",
  logic: "Логика",
};

export const SKIP_REASON_LABELS = {
  ignored_dir: "игнорируемая папка",
  ignored_extension: "игнорируемое расширение",
  binary_file: "бинарный файл",
  file_too_large: "превышен размер",
  max_depth_exceeded: "превышена глубина",
  max_files_exceeded: "превышен лимит файлов",
  symlink: "символическая ссылка",
  not_regular_file: "не обычный файл",
  unreadable: "нет доступа",
  excluded_pattern: "исключено фильтром",
  max_total_bytes_exceeded: "превышен общий объём",
};

export function toCount(value) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

function str(value) {
  return typeof value === "string" ? value : "";
}

function oneOf(value, allowed, fallback) {
  return allowed.includes(value) ? value : fallback;
}

/** Copy only the fields the panel shows; unknown enum values fall back to safe ones. */
export function normalizeFinding(raw) {
  const f = raw && typeof raw === "object" ? raw : {};
  const lineStart = Math.max(1, toCount(f.line_start));
  return {
    id: str(f.id),
    severity: oneOf(f.severity, SEVERITIES, "info"),
    category: oneOf(f.category, CATEGORIES, "logic"),
    title: str(f.title) || "Без названия",
    description: str(f.description),
    filePath: str(f.file_path),
    lineStart,
    lineEnd: Math.max(lineStart, toCount(f.line_end)),
    snippet: str(f.snippet),
    maskedSecret: str(f.masked_secret),
    verified: f.verified === true,
    recommendation: str(f.recommendation),
    ruleId: str(f.rule_id),
  };
}

export function locationLabel(finding) {
  const lines = finding.lineEnd > finding.lineStart
    ? `${finding.lineStart}–${finding.lineEnd}`
    : `${finding.lineStart}`;
  return `${finding.filePath || "?"}:${lines}`;
}

/** Filter by severity/category sets and a case-insensitive text query. */
export function filterFindings(findings, { severities, categories, query = "" }) {
  const needle = String(query).trim().toLowerCase();
  return findings.filter((f) => {
    if (severities && !severities.has(f.severity)) return false;
    if (categories && !categories.has(f.category)) return false;
    if (!needle) return true;
    return [f.title, f.description, f.filePath, f.ruleId, f.snippet, f.recommendation]
      .some((text) => text.toLowerCase().includes(needle));
  });
}

export function summaryModel(summary) {
  const s = summary && typeof summary === "object" ? summary : {};
  const bySeverity = s.findings_by_severity ?? {};
  const byCategory = s.findings_by_category ?? {};
  const total = toCount(s.findings_total);
  const verified = Math.min(toCount(s.findings_verified), total);
  return {
    severities: SEVERITIES.map((key) => ({ key, label: SEVERITY_LABELS[key], count: toCount(bySeverity[key]) })),
    categories: CATEGORIES.map((key) => ({ key, label: CATEGORY_LABELS[key], count: toCount(byCategory[key]) })),
    total,
    verified,
    unverified: total - verified,
    verifiedPercent: total ? Math.round((verified / total) * 100) : 0,
    filesCollected: toCount(s.files_collected),
    filesSkipped: toCount(s.files_skipped),
    maxSeverity: oneOf(s.max_severity, SEVERITIES, null),
    llmEnabled: s.llm_enabled === true,
  };
}

/** Skipped files grouped by reason, most frequent first. */
export function skippedByReason(skippedFiles) {
  const counts = new Map();
  for (const item of Array.isArray(skippedFiles) ? skippedFiles : []) {
    const reason = str(item?.reason) || "unknown";
    counts.set(reason, (counts.get(reason) ?? 0) + 1);
  }
  return [...counts.entries()]
    .map(([reason, count]) => ({ reason, label: SKIP_REASON_LABELS[reason] ?? reason, count }))
    .sort((a, b) => b.count - a.count || a.reason.localeCompare(b.reason));
}
