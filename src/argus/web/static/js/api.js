// HTTP client for argus-api: GET /health, GET /ui/config, POST /scans and the
// folder access endpoints under /api/v1 (roots, suggestions, browse, settings).
// Turns every failure into an ApiError with a user-facing Russian message.

export const NETWORK_ERROR = 0;

// Sent with every request that changes state; the server refuses changes
// without it, and a foreign web page cannot add it without a CORS preflight.
export const CLIENT_HEADERS = Object.freeze({ "X-Argus-Client": "panel" });

export class ApiError extends Error {
  constructor(status, message, detail = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

function detailText(detail) {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && detail.length > 0 && typeof detail[0]?.msg === "string") {
    return detail[0].msg;
  }
  return "";
}

/** Map an HTTP status (0 = connection failed) and the API's `detail` to a message. */
export function describeError(status, detail = null) {
  const text = detailText(detail);
  switch (status) {
    case NETWORK_ERROR:
      return "Нет связи с сервером ARGUS. Проверьте, что argus-api запущен, и повторите.";
    case 400:
      if (text.includes("must be absolute")) return "Укажите полный путь, например C:\\Users\\Имя\\Projects или /home/имя/code.";
      if (text.includes("too many allowed")) return "Слишком много разрешённых папок. Удалите ненужные и повторите.";
      if (text.includes("cannot be read")) return "Папку не удалось прочитать.";
      if (text.includes("may not exceed")) return "Лимит в запросе превышает серверный лимит.";
      if (text.includes("confirm")) return "Нужно явное подтверждение действия.";
      if (text.includes("not a directory")) return "Указанный путь не является папкой.";
      if (text.includes("cannot be resolved")) return "Путь не удаётся разрешить (нет прав доступа или цикл ссылок).";
      if (text.includes("host")) return "Сервер отклонил заголовок Host. Откройте панель через http://127.0.0.1 или http://localhost.";
      return "Сервер отклонил запрос (400).";
    case 403:
      if (text.includes("LLM")) return "LLM-режим выключен. Включите его галочкой «Использовать LLM-агентов».";
      if (text.includes("ARGUS_API_ENABLE_UI")) return "Управление доступом к папкам выключено на сервере (ARGUS_API_ENABLE_UI=0).";
      if (text.includes("web panel")) return "Панель доступна только с этого компьютера.";
      if (text.includes("X-Argus-Client") || text.includes("cross-origin")) return "Запрос отклонён: менять доступ к папкам можно только из панели ARGUS.";
      if (text.includes("no permission")) return "Нет прав на чтение этой папки.";
      if (text.includes("symbolic link")) return "Патч не применён: путь к файлу проходит через символическую ссылку.";
      if (text.includes("no longer inside")) return "Патч не применён: папка больше не входит в разрешённые.";
      if (text.includes("SHANNON")) return "SHANNON можно запускать только против локального приложения (localhost) после явного включения.";
      return "Доступ запрещён: папка вне разрешённых каталогов. Разрешите доступ к ней в блоке «Папки для проверки» (или через ARGUS_API_ALLOWED_ROOTS).";
    case 404:
      if (text.includes("allowed list")) return "Этой папки уже нет в списке разрешённых.";
      if (text.includes("patch")) return "Патч не найден или устарел. Запустите агентов заново.";
      if (text.includes("SHANNON")) return "Запуск SHANNON не найден.";
      return "Папка не найдена. Проверьте путь.";
    case 409:
      if (text.includes("already applied") || text.includes("already present")) return "Этот патч уже применён.";
      if (text.includes("not applied")) return "Патч не применён, откатывать нечего.";
      if (text.includes("changed")) return "Файл изменился после предпросмотра. Запустите агентов заново.";
      return "Эта папка задана на сервере (ARGUS_API_ALLOWED_ROOTS), убрать её из панели нельзя.";
    case 422:
      if (text.includes("api_key")) return "Ключ API выглядит некорректно: 20–512 символов без пробелов.";
      return text
        ? `Некорректный запрос: ${text}.`
        : "Некорректный запрос: проверьте путь к папке.";
    case 429:
      return "Сейчас выполняется другое сканирование. Дождитесь его окончания и повторите.";
    case 503:
      if (text.includes("secure key storage")) return "На этом компьютере нет защищённого хранилища ключей (keyring). Задайте ключ переменной окружения ANTHROPIC_API_KEY.";
      if (text.includes("keyring") || text.includes("DPAPI") || text.includes("encrypted key")) return "Системное хранилище ключей отказало. Разблокируйте его или задайте ANTHROPIC_API_KEY.";
      if (text.includes("SHANNON")) return "SHANNON недоступен: он не установлен или не настроен (ARGUS_SHANNON_CMD).";
      return "LLM-провайдер не настроен на сервере. Выключите LLM или настройте учётные данные.";
    case 500:
      if (text.includes("state file")) return "Не удалось сохранить настройки в ~/.argus/state.json. Проверьте права на домашнюю папку.";
      return "Внутренняя ошибка сервера. Подробности в логе argus-api.";
    default:
      return `Неожиданный ответ сервера (${status}).`;
  }
}

/** Client-side check before a request; the server validates again. */
export function validatePath(path, maxChars = 4096) {
  const value = String(path ?? "").trim();
  if (!value) return "Укажите путь к папке.";
  if (value.includes("\u0000")) return "Путь не должен содержать NUL-символ.";
  if (value.length > maxChars) return `Путь длиннее ${maxChars} символов.`;
  return null;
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
    throw new ApiError(NETWORK_ERROR, describeError(NETWORK_ERROR));
  }
  let body = null;
  try {
    body = await response.json();
  } catch {
    body = null;
  }
  if (!response.ok) {
    const detail = body && typeof body === "object" ? body.detail ?? null : null;
    throw new ApiError(response.status, describeError(response.status, detail), detail);
  }
  if (body === null || typeof body !== "object") {
    throw new ApiError(response.status, "Сервер вернул некорректный ответ.");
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
