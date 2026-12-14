// HTTP client for argus-api: GET /health, GET /ui/config, POST /scans.
// Turns every failure into an ApiError with a user-facing Russian message.

export const NETWORK_ERROR = 0;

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
      if (text.includes("may not exceed")) return "Лимит в запросе превышает серверный лимит.";
      if (text.includes("not a directory")) return "Указанный путь не является папкой.";
      if (text.includes("cannot be resolved")) return "Путь не удаётся разрешить (нет прав доступа или цикл ссылок).";
      if (text.includes("host")) return "Сервер отклонил заголовок Host. Откройте панель через http://127.0.0.1 или http://localhost.";
      return "Сервер отклонил запрос (400).";
    case 403:
      if (text.includes("LLM")) return "LLM-режим выключен на сервере (нужен ARGUS_API_ENABLE_LLM=1).";
      if (text.includes("web panel")) return "Панель доступна только с этого компьютера.";
      return "Доступ запрещён: папка вне разрешённых каталогов (ARGUS_API_ALLOWED_ROOTS).";
    case 404:
      return "Папка не найдена. Проверьте путь.";
    case 422:
      return text
        ? `Некорректный запрос: ${text}.`
        : "Некорректный запрос: проверьте путь к папке.";
    case 429:
      return "Сейчас выполняется другое сканирование. Дождитесь его окончания и повторите.";
    case 503:
      return "LLM-провайдер не настроен на сервере. Выключите LLM или настройте учётные данные.";
    case 500:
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

/** Body of POST /scans. LLM is requested only if the user asked and the server allows it. */
export function buildScanRequest(path, llmRequested, llmAvailable) {
  return {
    path: String(path).trim(),
    format: "both",
    llm: Boolean(llmRequested && llmAvailable),
  };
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
