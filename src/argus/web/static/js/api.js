// HTTP client for argus-api: GET /health, GET /ui/config, POST /scans and the
// folder access endpoints under /api/v1 (roots, suggestions, browse, settings).
// Turns every failure into an ApiError whose user-facing message follows the
// panel language (see i18n.js): the message is looked up when it is read.

import { t } from "./i18n.js";

export const NETWORK_ERROR = 0;

// Sent with every request that changes state; the server refuses changes
// without it, and a foreign web page cannot add it without a CORS preflight.
export const CLIENT_HEADERS = Object.freeze({ "X-Argus-Client": "panel" });

export class ApiError extends Error {
  /** `key`/`params` name the message in the I18N dictionary. */
  constructor(status, key, detail = null, params = null) {
    super();
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
    this.key = key;
    this.params = params;
  }

  get message() {
    return t(this.key, this.params);
  }
}

function detailText(detail) {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && detail.length > 0 && typeof detail[0]?.msg === "string") {
    return detail[0].msg;
  }
  return "";
}

/** Map an HTTP status (0 = connection failed) and the API's `detail` to `{key, params}`. */
export function errorKey(status, detail = null) {
  const text = detailText(detail);
  const k = (key, params = null) => ({ key, params });
  switch (status) {
    case NETWORK_ERROR:
      return k("err.network");
    case 400:
      if (text.includes("must be absolute")) return k("err.400.absolute");
      if (text.includes("too many allowed")) return k("err.400.tooManyRoots");
      if (text.includes("cannot be read")) return k("err.400.unreadable");
      if (text.includes("may not exceed")) return k("err.400.limit");
      if (text.includes("confirm")) return k("err.400.confirm");
      if (text.includes("not a directory")) return k("err.400.notDir");
      if (text.includes("cannot be resolved")) return k("err.400.unresolved");
      if (text.includes("host")) return k("err.400.host");
      return k("err.400");
    case 403:
      if (text.includes("LLM")) return k("err.403.llm");
      if (text.includes("ARGUS_API_ENABLE_UI")) return k("err.403.ui");
      if (text.includes("web panel")) return k("err.403.panel");
      if (text.includes("X-Argus-Client") || text.includes("cross-origin")) return k("err.403.client");
      if (text.includes("no permission")) return k("err.403.permission");
      if (text.includes("symbolic link")) return k("err.403.symlink");
      if (text.includes("no longer inside")) return k("err.403.notInside");
      if (text.includes("SHANNON")) return k("err.403.shannon");
      return k("err.403");
    case 404:
      if (text.includes("allowed list")) return k("err.404.allowed");
      if (text.includes("patch")) return k("err.404.patch");
      if (text.includes("SHANNON")) return k("err.404.shannon");
      return k("err.404");
    case 409:
      if (text.includes("already applied") || text.includes("already present")) return k("err.409.applied");
      if (text.includes("not applied")) return k("err.409.notApplied");
      if (text.includes("changed")) return k("err.409.changed");
      return k("err.409");
    case 422:
      if (text.includes("api_key")) return k("err.422.key");
      return text ? k("err.422.detail", { detail: text }) : k("err.422");
    case 429:
      return k("err.429");
    case 503:
      if (text.includes("secure key storage")) return k("err.503.noStore");
      if (text.includes("keyring") || text.includes("DPAPI") || text.includes("encrypted key")) return k("err.503.store");
      if (text.includes("SHANNON")) return k("err.503.shannon");
      return k("err.503");
    case 500:
      if (text.includes("state file")) return k("err.500.state");
      return k("err.500");
    default:
      return k("err.unexpected", { status });
  }
}

/** The same, as text in the current language. */
export function describeError(status, detail = null) {
  const { key, params } = errorKey(status, detail);
  return t(key, params);
}

/** Client-side check before a request; the server validates again. `{key, params}` or null. */
export function pathProblem(path, maxChars = 4096) {
  const value = String(path ?? "").trim();
  if (!value) return { key: "path.empty", params: null };
  if (value.includes("\u0000")) return { key: "path.nul", params: null };
  if (value.length > maxChars) return { key: "path.tooLong", params: { max: maxChars } };
  return null;
}

/** The same, as text in the current language (null when the path is fine). */
export function validatePath(path, maxChars = 4096) {
  const problem = pathProblem(path, maxChars);
  return problem ? t(problem.key, problem.params) : null;
}

/** "dist/**, *.min.js" -> ["dist/**", "*.min.js"] (commas or new lines, blanks dropped, max 50). */
export function parseGlobList(text) {
  return String(text ?? "")
    .split(/[,\n]/)
    .map((v) => v.trim())
    .filter((v) => v.length > 0)
    .slice(0, 50);
}

/** `{exclude, include}` for a request, or null when both are empty. */
export function buildFilters(excludeText, includeText) {
  const exclude = parseGlobList(excludeText);
  const include = parseGlobList(includeText);
  return exclude.length || include.length ? { exclude, include } : null;
}

/** Body of POST /scans. LLM is requested only if the user asked and the server allows it. */
export function buildScanRequest(path, llmRequested, llmAvailable, filters = null) {
  const request = {
    path: String(path).trim(),
    format: "both",
    llm: Boolean(llmRequested && llmAvailable),
  };
  if (filters) request.filters = filters;
  return request;
}

export async function requestJson(url, init = {}, fetchImpl = globalThis.fetch) {
  let response;
  try {
    response = await fetchImpl(url, {
      ...init,
      headers: { Accept: "application/json", ...(init.headers ?? {}) },
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
    });
  } catch {
    const { key, params } = errorKey(NETWORK_ERROR);
    throw new ApiError(NETWORK_ERROR, key, null, params);
  }
  let body = null;
  try {
    body = await response.json();
  } catch {
    body = null;
  }
  if (!response.ok) {
    const detail = body && typeof body === "object" ? body.detail ?? null : null;
    const { key, params } = errorKey(response.status, detail);
    throw new ApiError(response.status, key, detail, params);
  }
  if (body === null || typeof body !== "object") {
    throw new ApiError(response.status, "err.badResponse");
  }
  return body;
}

export function fetchHealth(fetchImpl) {
  return requestJson("/health", { method: "GET" }, fetchImpl);
}

export function fetchPanelConfig(fetchImpl) {
  return requestJson("/ui/config", { method: "GET" }, fetchImpl);
}

export function runScan(request, fetchImpl) {
  return requestJson(
    "/scans",
    { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(request) },
    fetchImpl,
  );
}

function sendJson(method, url, body, fetchImpl) {
  return requestJson(
    url,
    { method, headers: { "Content-Type": "application/json", ...CLIENT_HEADERS }, body: JSON.stringify(body) },
    fetchImpl,
  );
}

export function fetchRoots(fetchImpl) {
  return requestJson("/api/v1/roots", { method: "GET" }, fetchImpl);
}

export function addRoot(path, fetchImpl) {
  return sendJson("POST", "/api/v1/roots", { path: String(path).trim() }, fetchImpl);
}

export function removeRoot(path, fetchImpl) {
  const url = `/api/v1/roots?${new URLSearchParams({ path: String(path) })}`;
  return requestJson(url, { method: "DELETE", headers: { ...CLIENT_HEADERS } }, fetchImpl);
}

export function fetchSuggestions(fetchImpl) {
  return requestJson("/api/v1/roots/suggestions", { method: "GET" }, fetchImpl);
}

/** Live listing: with no path the server returns the allowed roots. */
export function browseUrl(path = null, showHidden = null) {
  const params = new URLSearchParams();
  if (path) params.set("path", String(path));
  if (showHidden !== null && showHidden !== undefined) params.set("show_hidden", showHidden ? "true" : "false");
  const query = params.toString();
  return query ? `/api/v1/browse?${query}` : "/api/v1/browse";
}

export function browseFolder(path, showHidden, fetchImpl) {
  return requestJson(browseUrl(path, showHidden), { method: "GET" }, fetchImpl);
}

export function fetchSettings(fetchImpl) {
  return requestJson("/api/v1/settings", { method: "GET" }, fetchImpl);
}

export function saveSettings(updates, fetchImpl) {
  return sendJson("PUT", "/api/v1/settings", updates, fetchImpl);
}

/** LLM mode status: enabled, source, has_api_key, key_hint (never the key). */
export function fetchLlmStatus(fetchImpl) {
  return requestJson("/api/v1/llm", { method: "GET" }, fetchImpl);
}

/** `{enabled: bool|null}` and/or `{api_key: string|null}`; applied without a restart. */
export function updateLlm(update, fetchImpl) {
  return sendJson("PATCH", "/api/v1/llm", update, fetchImpl);
}

// --- Red -> Blue -> Analyst, patches, experience, SHANNON (all panel-only) ---

export function runAgents(request, fetchImpl) {
  return sendJson("POST", "/api/v1/agents/runs", request, fetchImpl);
}

export function fetchPatch(id, fetchImpl) {
  return requestJson(`/api/v1/patches/${encodeURIComponent(id)}`, { method: "GET" }, fetchImpl);
}

/** Writes the file: only after the user confirmed it in the panel. */
export function applyPatch(id, fetchImpl) {
  return sendJson("POST", `/api/v1/patches/${encodeURIComponent(id)}/apply`, { confirm: true }, fetchImpl);
}

export function revertPatch(id, fetchImpl) {
  return sendJson("POST", `/api/v1/patches/${encodeURIComponent(id)}/revert`, { confirm: true }, fetchImpl);
}

export function fetchExperience(fetchImpl) {
  return requestJson("/api/v1/experience", { method: "GET" }, fetchImpl);
}

export function sendFeedback(feedback, fetchImpl) {
  return sendJson("POST", "/api/v1/experience/feedback", feedback, fetchImpl);
}

export function fetchShannonStatus(fetchImpl) {
  return requestJson("/api/v1/integrations/shannon", { method: "GET" }, fetchImpl);
}
