// Entry point: wires the language switch, status bar, scan form, summary,
// findings and export.
//
// Language: every UI string lives in the `I18N = { en: {...}, ru: {...} }`
// dictionary (defined in i18n.js so the Node unit tests and every view module
// can share it without importing this entry point, and re-exported here). The
// EN | RU pill in the header switches it live; the choice is kept in
// localStorage under `argus_lang` (default "en").

import { ApiError, NETWORK_ERROR, buildFilters, buildScanRequest, fetchHealth, fetchPanelConfig, pathProblem, runScan } from "./api.js";
import { initAgents, renderWarnings } from "./agents.js";
import { byId, setText } from "./dom.js";
import { I18N, LANGS, applyTranslations, getLang, loadLang, onLangChange, setI18n, setLang } from "./i18n.js";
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
  summary: null,
};

export { I18N };

function setStatus(kind, key, params = null) {
  byId("status-dot").dataset.state = kind;
  setI18n(byId("status-text"), key, params);
  byId("status-retry").hidden = kind !== "offline";
}

// The LLM switch (llm.js) reports the live server state here.
function setLlmAvailability(available) {
  state.llmAvailable = available;
}

async function loadStatus() {
  setStatus("pending", "status.checking");
  try {
    const health = await fetchHealth();
    const ok = health.status === "ok";
    setStatus(ok ? "online" : "offline", ok ? "status.online" : "status.error");
    if (typeof health.version === "string") setI18n(byId("status-version"), "status.version", { version: health.version });
    else setText(byId("status-version"), "");
    await loadLlm();
  } catch (error) {
    if (error instanceof ApiError) setStatus("offline", error.key, error.params);
    else setStatus("offline", "status.offline");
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

function setMessage(kind, key, params = null) {
  const node = byId("scan-message");
  node.dataset.kind = kind;
  setI18n(node, key, params);
}

function setBusy(busy) {
  state.busy = busy;
  setExplorerBusy(busy);
  const button = byId("scan-run");
  button.disabled = busy;
  setI18n(button, busy ? "scan.running" : "scan.run");
  byId("scan-form").setAttribute("aria-busy", busy ? "true" : "false");
  byId("scan-path").disabled = busy;
  setLlmBusy(busy);
}

function showResults(body) {
  state.report = body.report && typeof body.report === "object" ? body.report : null;
  state.markdown = typeof body.markdown === "string" ? body.markdown : null;
  const rawFindings = Array.isArray(state.report?.findings) ? state.report.findings : [];
  state.findings = rawFindings.map(normalizeFinding);
  state.summary = body.summary ?? null;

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
  const invalid = pathProblem(path, state.maxPathChars);
  if (invalid) {
    setMessage("error", invalid.key, invalid.params);
    return;
  }
  const request = buildScanRequest(path, byId("scan-llm").checked, state.llmAvailable, currentScanFilters());
  setBusy(true);
  setMessage("info", request.llm ? "scan.progressLlm" : "scan.progress");
  try {
    const body = await runScan(request);
    showResults(body);
    const total = body.summary?.findings_total ?? 0;
    setMessage("ok", "scan.done", { count: total });
  } catch (error) {
    if (error instanceof ApiError) setMessage("error", error.key, error.params);
    else setMessage("error", "scan.failed");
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
  if (pathProblem(path, state.maxPathChars)) return null;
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

// ------------------------------------------------------------------ language
function renderLangSwitch() {
  const lang = getLang();
  for (const button of document.querySelectorAll("#lang-switch [data-lang]")) {
    button.setAttribute("aria-pressed", button.dataset.lang === lang ? "true" : "false");
  }
}

/** Re-translate the page in place: no reload, no lost form input or results. */
function onLanguage() {
  if (state.report || state.summary) {
    // Findings and the summary are rebuilt from the report the browser already has.
    const rawFindings = Array.isArray(state.report?.findings) ? state.report.findings : [];
    state.findings = rawFindings.map(normalizeFinding);
    renderSummary(state.summary, state.report);
    renderFindings(state.findings, currentFilters());
  }
  applyTranslations(document);
  renderLangSwitch();
}

function initLanguage() {
  loadLang();
  applyTranslations(document);
  renderLangSwitch();
  for (const button of document.querySelectorAll("#lang-switch [data-lang]")) {
    if (!LANGS.includes(button.dataset.lang)) continue;
    button.addEventListener("click", () => setLang(button.dataset.lang));
  }
  onLangChange(onLanguage);
}

function init() {
  initLanguage();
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
