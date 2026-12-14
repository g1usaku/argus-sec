// Entry point: wires the status bar, scan form, summary, findings and export.

import { ApiError, NETWORK_ERROR, buildFilters, buildScanRequest, fetchHealth, fetchPanelConfig, runScan, validatePath } from "./api.js";
import { initAgents, renderWarnings } from "./agents.js";
import { byId, setText } from "./dom.js";
import { reportBaseName, reportJsonText, downloadText } from "./export.js";
import { initFolderAccess, setExplorerBusy } from "./explorer.js";
import { currentFilters, renderFindings, setupFilters } from "./findings.js";
import { initLlm, loadLlm, setLlmBusy } from "./llm.js";
import { normalizeFinding } from "./model.js";
import { renderSummary } from "./summary.js";

const state = {
  llmAvailable: false,
  busy: false,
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

// The LLM switch (llm.js) reports the live server state here.
function setLlmAvailability(available) {
  state.llmAvailable = available;
}

async function loadStatus() {
  setStatus("pending", "Проверяю сервер…");
  try {
    const health = await fetchHealth();
    setStatus(health.status === "ok" ? "online" : "offline", health.status === "ok" ? "Сервер доступен" : "Сервер отвечает с ошибкой");
    setText(byId("status-version"), typeof health.version === "string" ? `версия ${health.version}` : "");
    await loadLlm();
  } catch (error) {
    setStatus("offline", error instanceof ApiError ? error.message : "Сервер недоступен");
    setText(byId("status-version"), "");
    return;
  }
  try {
    const config = await fetchPanelConfig();
    if (Number.isInteger(config.max_path_chars)) state.maxPathChars = config.max_path_chars;
  } catch {
    // Defaults are fine; the server validates every path anyway.
  }
}

/** Called by the folder explorer: put the folder into the form and start the scan. */
function scanFolder(path) {
  if (state.busy) return;
  byId("scan-path").value = path;
  byId("scan-form").requestSubmit();
}

function setMessage(kind, text) {
  const node = byId("scan-message");
  node.dataset.kind = kind;
  setText(node, text);
}

function setBusy(busy) {
  state.busy = busy;
  setExplorerBusy(busy);
  const button = byId("scan-run");
  button.disabled = busy;
  setText(button, busy ? "Сканирование…" : "Запустить скан");
  byId("scan-form").setAttribute("aria-busy", busy ? "true" : "false");
  byId("scan-path").disabled = busy;
  setLlmBusy(busy);
}

function showResults(body) {
  state.report = body.report && typeof body.report === "object" ? body.report : null;
  state.markdown = typeof body.markdown === "string" ? body.markdown : null;
  const rawFindings = Array.isArray(state.report?.findings) ? state.report.findings : [];
  state.findings = rawFindings.map(normalizeFinding);

  renderSummary(body.summary, state.report);
  renderWarnings("scan-warnings", body.warnings);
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
  const request = buildScanRequest(path, byId("scan-llm").checked, state.llmAvailable, currentScanFilters());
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

function currentScanFilters() {
  return buildFilters(byId("scan-exclude").value, byId("scan-include").value);
}

/** Same folder, LLM choice and filters as the scan form, for the agents. */
function agentRequest() {
  const path = byId("scan-path").value;
  if (validatePath(path, state.maxPathChars)) return null;
  const { format, ...request } = buildScanRequest(path, byId("scan-llm").checked, state.llmAvailable, currentScanFilters());
  return request;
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
  initLlm({ onChange: setLlmAvailability });
  byId("status-retry").addEventListener("click", loadStatus);
  byId("download-json").addEventListener("click", () => onDownload("json"));
  byId("download-md").addEventListener("click", () => onDownload("md"));
  setupFilters(() => renderFindings(state.findings, currentFilters()));
  loadStatus();
  initFolderAccess({ onScan: scanFolder });
  initAgents({ getRequest: agentRequest });
}

init();
