// Pure helpers for the folder access block (no DOM, unit-tested in Node).

/** Keep folders whose name contains the query (case-insensitive). */
export function filterEntries(entries, query) {
  const list = Array.isArray(entries) ? entries.filter((e) => e && typeof e.name === "string" && typeof e.path === "string") : [];
  const needle = String(query ?? "").trim().toLocaleLowerCase();
  if (!needle) return list;
  return list.filter((entry) => entry.name.toLocaleLowerCase().includes(needle));
}

/** "2026-12-14T19:26:40Z" -> local date and time, "" for anything else. */
export function formatModified(iso, locale = "ru-RU") {
  if (typeof iso !== "string" || !iso) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleString(locale, { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" });
}

/** Normalize GET /api/v1/roots into something the view can trust. */
export function normalizeRoots(body) {
  const roots = Array.isArray(body?.roots) ? body.roots : [];
  return {
    roots: roots
      .filter((r) => r && typeof r.path === "string")
      .map((r) => ({
        path: r.path,
        name: typeof r.name === "string" && r.name ? r.name : r.path,
        source: r.source === "user" ? "user" : "server",
        available: r.available === true,
        removable: r.removable === true,
      })),
    needsSetup: body?.needs_setup === true,
    stateFile: typeof body?.state_file === "string" ? body.state_file : "",
  };
}

/** Normalize GET /api/v1/browse. `current` is null when listing the roots. */
export function normalizeListing(body) {
  const crumbs = Array.isArray(body?.breadcrumbs) ? body.breadcrumbs : [];
  return {
    current: typeof body?.current_path === "string" ? body.current_path : null,
    parent: typeof body?.parent_path === "string" ? body.parent_path : null,
    breadcrumbs: crumbs.filter((c) => c && typeof c.name === "string" && typeof c.path === "string"),
    entries: filterEntries(body?.entries, ""),
    truncated: body?.truncated === true,
  };
}

export function pluralFolders(count) {
  const n = Math.abs(count) % 100;
  const last = n % 10;
  if (n > 10 && n < 20) return `${count} папок`;
  if (last === 1) return `${count} папка`;
  if (last >= 2 && last <= 4) return `${count} папки`;
  return `${count} папок`;
}

/** Returns true if a refresh may start now (not busy, not within `minGapMs` of the last one). */
export function shouldAutoRefresh(lastAt, now, busy, minGapMs = 1000) {
  return !busy && (lastAt === null || now - lastAt >= minGapMs);
}
