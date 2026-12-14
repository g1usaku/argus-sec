// Entry point: wires the status bar, scan form, summary, findings and export.

import { ApiError, NETWORK_ERROR, buildScanRequest, fetchHealth, fetchPanelConfig, runScan, validatePath } from "./api.js";
import { byId, clear, el, setText } from "./dom.js";
import { reportBaseName, reportJsonText, downloadText } from "./export.js";
import { currentFilters, renderFindings, setupFilters } from "./findings.js";
import { normalizeFinding } from "./model.js";
import { renderSummary } from "./summary.js";

const state = {
  llmAvailable: false,
  maxPathChars: 4096,
  findings: [],
  report: null,
  markdown: null,
};

function setStatus(kind, text) {
  byId("status-dot").dataset.state = kind;
  setText(byId("status-text"), text);
  byId("status-retry").hidden = kind !== "offline";
}

function setLlmAvailability(available) {
  state.llmAvailable = available;
  const toggle = byId("scan-llm");
  toggle.disabled = !available;
  if (!available) toggle.checked = false;
  byId("llm-hint").hidden = available;
  byId("llm-warning").hidden = !(available && toggle.checked);
  setText(byId("status-llm"), available ? "LLM: доступен" : "LLM: выключен");
}

async function loadStatus() {
  setStatus("pending", "Проверяю сервер…");
  try {
    const health = await fetchHealth();
    setStatus(health.status === "ok" ? "online" : "offline", health.status === "ok" ? "Сервер доступен" : "Сервер отвечает с ошибкой");
    setText(byId("status-version"), typeof health.version === "string" ? `версия ${health.version}` : "");
    setLlmAvailability(health.llm_available === true);
  } catch (error) {
    setStatus("offline", error instanceof ApiError ? error.message : "Сервер недоступен");
    setText(byId("status-version"), "");
    setLlmAvailability(false);
    return;
  }
  try {
    const config = await fetchPanelConfig();
    renderRoots(Array.isArray(config.allowed_roots) ? config.allowed_roots : []);
    if (Number.isInteger(config.max_path_chars)) state.maxPathChars = config.max_path_chars;
  } catch {
    renderRoots([]);
  }
}

function renderRoots(roots) {
  const list = byId("roots-list");
  clear(list);
  const paths = roots.filter((r) => typeof r === "string");
  for (const root of paths) {
    const button = el("button", { className: "root", text: root, attrs: { type: "button", title: "Подставить в поле пути" } });
    button.addEventListener("click", () => {
      const input = byId("scan-path");
      input.value = root;
      input.focus();
    });
    list.append(el("li", {}, [button]));
  }
  setText(
    byId("roots-hint-text"),
    paths.length
      ? "Разрешённые каталоги (ARGUS_API_ALLOWED_ROOTS), можно выбрать папку внутри любого из них:"
      : "Можно сканировать только папки внутри разрешённых каталогов (ARGUS_API_ALLOWED_ROOTS).",
  );
}

function setMessage(kind, text) {
  const node = byId("scan-message");
  node.dataset.kind = kind;
  setText(node, text);
}

function setBusy(busy) {
  const button = byId("scan-run");
  button.disabled = busy;
  setText(button, busy ? "Сканирование…" : "Запустить скан");
  byId("scan-form").setAttribute("aria-busy", busy ? "true" : "false");
  byId("scan-path").disabled = busy;
  byId("scan-llm").disabled = busy || !state.llmAvailable;
}

function showResults(body) {
  state.report = body.report && typeof body.report === "object" ? body.report : null;
  state.markdown = typeof body.markdown === "string" ? body.markdown : null;
  const rawFindings = Array.isArray(state.report?.findings) ? state.report.findings : [];
  state.findings = rawFindings.map(normalizeFinding);

  renderSummary(body.summary, state.report);
  renderFindings(state.findings, currentFilters());
  byId("download-json").hidden = state.report === null;
  byId("download-md").hidden = state.markdown === null;
  byId("results").hidden = false;
  byId("findings").hidden = false;
}

async function onSubmit(event) {
  event.preventDefault();
  const path = byId("scan-path").value;
  const invalid = validatePath(path, state.maxPathChars);
  if (invalid) {
    setMessage("error", invalid);
    return;
  }
  const request = buildScanRequest(path, byId("scan-llm").checked, state.llmAvailable);
  setBusy(true);
  setMessage("info", request.llm ? "Идёт сканирование с LLM, это может занять несколько минут…" : "Идёт сканирование…");
  try {
    const body = await runScan(request);
    showResults(body);
    const total = body.summary?.findings_total ?? 0;
    setMessage("ok", `Готово: найдено ${total}.`);
  } catch (error) {
    setMessage("error", error instanceof ApiError ? error.message : "Не удалось выполнить сканирование.");
    if (error instanceof ApiError && error.status === NETWORK_ERROR) loadStatus();
  } finally {
    setBusy(false);
  }
}

function onDownload(kind) {
  const base = reportBaseName(state.report?.target_path);
  if (kind === "json" && state.report) {
    downloadText(reportJsonText(state.report), `${base}.json`, "application/json");
  } else if (kind === "md" && state.markdown !== null) {
    downloadText(state.markdown, `${base}.md`, "text/markdown");
  }
}

function init() {
  byId("scan-form").addEventListener("submit", onSubmit);
  byId("scan-llm").addEventListener("change", () => setLlmAvailability(state.llmAvailable));
  byId("status-retry").addEventListener("click", loadStatus);
  byId("download-json").addEventListener("click", () => onDownload("json"));
  byId("download-md").addEventListener("click", () => onDownload("md"));
  setupFilters(() => renderFindings(state.findings, currentFilters()));
  loadStatus();
}

init();
