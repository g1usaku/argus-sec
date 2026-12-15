// LLM mode switch: the checkbox turns Logic Auditor + Verifier on or off on the
// server (PATCH /api/v1/llm) with no restart; the API key can be saved or
// cleared here when the environment has none. The server keeps it in the OS
// secret store (Credential Manager / Keychain / Secret Service, or DPAPI), never
// in state.json, and answers with `has_api_key` and the last four characters only.

import { ApiError, fetchLlmStatus, updateLlm } from "./api.js";
import { byId, setText } from "./dom.js";
import { onLangChange, setI18n, t } from "./i18n.js";

function savedKey(status) {
  return status.key_source === "keyring" || status.key_source === "dpapi";
}

/** Pure: what the controls should show for a GET /api/v1/llm body (null = unreachable). */
export function llmView(status, { busy = false } = {}) {
  if (!status || typeof status !== "object") {
    return {
      checked: false, disabled: true, header: t("llm.headerOff"), warning: false,
      hint: t("llm.unreachable"), showKeyInput: false, showClear: false, keyText: "",
    };
  }
  const enabled = status.enabled === true;
  const hasKey = status.has_api_key === true;
  const hint = [];
  if (enabled) {
    hint.push(t(hasKey ? "llm.hintOnKey" : "llm.hintOnNoKey"));
  } else {
    hint.push(t("llm.hintOff"));
  }
  if (status.provider_installed === false) hint.push(t("llm.hintProvider"));
  const secure = status.secure_storage === true;
  if (!hasKey && !secure) {
    hint.push(t("llm.hintNoStore"));
  }
  if (status.legacy_key_dropped === true && !hasKey) {
    hint.push(t("llm.hintLegacy"));
  }
  const hintText = typeof status.key_hint === "string" ? status.key_hint : "";
  const label = typeof status.secure_storage_label === "string" ? status.secure_storage_label : "";
  let keyText = "";
  if (savedKey(status)) keyText = t("llm.keySaved", { label: label ? ` (${label})` : "", hint: hintText });
  else if (status.key_source === "env") keyText = t("llm.keyEnv", { hint: hintText });
  return {
    checked: enabled,
    disabled: busy,
    header: t(enabled ? "llm.headerOn" : "llm.headerOff"),
    warning: enabled,
    hint: hint.join(" "),
    showKeyInput: !hasKey && secure,
    showClear: savedKey(status),
    keyText,
  };
}

const view = { status: null, loaded: false, busy: false, saving: false, onChange: () => {} };

function message(kind, key, params = null) {
  const node = byId("llm-message");
  node.dataset.kind = kind;
  setI18n(node, key, params);
}

function render() {
  const v = llmView(view.status, { busy: view.busy || view.saving });
  const toggle = byId("scan-llm");
  toggle.checked = v.checked;
  toggle.disabled = v.disabled;
  setText(byId("status-llm"), v.header);
  setText(byId("llm-hint"), v.hint);
  byId("llm-warning").hidden = !v.warning;
  byId("llm-key-block").hidden = !v.showKeyInput;
  byId("llm-key-save").disabled = view.saving;
  byId("llm-key-clear").hidden = !v.showClear;
  byId("llm-key-clear").disabled = view.saving;
  setText(byId("llm-key-status"), v.keyText);
  view.onChange(v.checked && view.status !== null);
}

async function apply(update, okKey) {
  const previous = view.status;
  if (typeof update.enabled === "boolean" && previous) {
    view.status = { ...previous, enabled: update.enabled }; // keep the box as clicked while saving
  }
  view.saving = true;
  render();
  try {
    view.status = await updateLlm(update);
    message("ok", okKey);
  } catch (error) {
    view.status = previous;
    if (error instanceof ApiError) message("error", error.key, error.params);
    else message("error", "llm.changeFailed");
  } finally {
    view.saving = false;
    render();
  }
}

export async function loadLlm() {
  try {
    view.status = await fetchLlmStatus();
  } catch {
    view.status = null;
  }
  view.loaded = true;
  render();
}

export function setLlmBusy(busy) {
  view.busy = busy;
  render();
}

function saveKey() {
  const input = byId("llm-key");
  const key = input.value.trim();
  if (!key) {
    message("error", "llm.keyEmpty");
    return;
  }
  input.value = "";
  apply({ api_key: key }, "llm.keySavedMsg");
}

export function initLlm({ onChange }) {
  view.onChange = onChange;
  byId("scan-llm").addEventListener("change", (event) => {
    const enabled = event.target.checked;
    apply({ enabled }, enabled ? "llm.enabledMsg" : "llm.disabledMsg");
  });
  byId("llm-key-save").addEventListener("click", saveKey);
  byId("llm-key").addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault(); // the field sits inside the scan form: do not start a scan
      saveKey();
    }
  });
  byId("llm-key-clear").addEventListener("click", () => apply({ api_key: null }, "llm.keyCleared"));
  // Header, hint and key status are built from the server state: rebuild them.
  onLangChange(() => {
    if (view.loaded) render();
  });
  // The status itself is loaded by app.js right after /health answers.
}
