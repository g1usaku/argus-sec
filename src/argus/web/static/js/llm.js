// LLM mode switch: the checkbox turns Logic Auditor + Verifier on or off on the
// server (PATCH /api/v1/llm) with no restart; the API key can be saved or
// cleared here when the environment has none. The server keeps it in the OS
// secret store (Credential Manager / Keychain / Secret Service, or DPAPI), never
// in state.json, and answers with `has_api_key` and the last four characters only.

import { ApiError, fetchLlmStatus, updateLlm } from "./api.js";
import { byId, setText } from "./dom.js";

function savedKey(status) {
  return status.key_source === "keyring" || status.key_source === "dpapi";
}

/** Pure: what the controls should show for a GET /api/v1/llm body (null = unreachable). */
export function llmView(status, { busy = false } = {}) {
  if (!status || typeof status !== "object") {
    return {
      checked: false, disabled: true, header: "LLM: выключен", warning: false,
      hint: "Не удалось получить состояние LLM-режима.", showKeyInput: false, showClear: false, keyText: "",
    };
  }
  const enabled = status.enabled === true;
  const hasKey = status.has_api_key === true;
  const hint = [];
  if (enabled) {
    hint.push(hasKey
      ? "LLM-агенты включены. Снимите галочку, чтобы выключить."
      : "LLM-режим включён, но ключ API не найден: укажите его ниже.");
  } else {
    hint.push("LLM-режим выключен. Поставьте галочку, чтобы включить: перезапуск сервера не нужен.");
  }
  if (status.provider_installed === false) hint.push('Для LLM нужен пакет anthropic: pip install -e ".[llm]".');
  const secure = status.secure_storage === true;
  if (!hasKey && !secure) {
    hint.push("Защищённое хранилище ключей недоступно на этом компьютере: задайте ключ переменной окружения ANTHROPIC_API_KEY и перезапустите argus-api.");
  }
  if (status.legacy_key_dropped === true && !hasKey) {
    hint.push("Старый ключ из state.json удалён, потому что его некуда безопасно перенести.");
  }
  const hintText = typeof status.key_hint === "string" ? status.key_hint : "";
  const label = typeof status.secure_storage_label === "string" ? status.secure_storage_label : "";
  let keyText = "";
  if (savedKey(status)) keyText = `Ключ API сохранён в системном хранилище${label ? ` (${label})` : ""}: ${hintText}.`;
  else if (status.key_source === "env") keyText = `Ключ API берётся из окружения (${hintText}).`;
  return {
    checked: enabled,
    disabled: busy,
    header: enabled ? "LLM: включен" : "LLM: выключен",
    warning: enabled,
    hint: hint.join(" "),
    showKeyInput: !hasKey && secure,
    showClear: savedKey(status),
    keyText,
  };
}

const view = { status: null, busy: false, saving: false, onChange: () => {} };

function message(kind, text) {
  const node = byId("llm-message");
  node.dataset.kind = kind;
  setText(node, text);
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

async function apply(update, okText) {
  const previous = view.status;
  if (typeof update.enabled === "boolean" && previous) {
    view.status = { ...previous, enabled: update.enabled }; // keep the box as clicked while saving
  }
  view.saving = true;
  render();
  try {
    view.status = await updateLlm(update);
    message("ok", okText);
  } catch (error) {
    view.status = previous;
    message("error", error instanceof ApiError ? error.message : "Не удалось изменить LLM-режим.");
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
    message("error", "Вставьте ключ API.");
    return;
  }
  input.value = "";
  apply({ api_key: key }, "Ключ сохранён в вашем профиле.");
}

export function initLlm({ onChange }) {
  view.onChange = onChange;
  byId("scan-llm").addEventListener("change", (event) => {
    const enabled = event.target.checked;
    apply({ enabled }, enabled ? "LLM-агенты включены для следующих сканирований." : "LLM-агенты выключены.");
  });
  byId("llm-key-save").addEventListener("click", saveKey);
  byId("llm-key").addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault(); // the field sits inside the scan form: do not start a scan
      saveKey();
    }
  });
  byId("llm-key-clear").addEventListener("click", () => apply({ api_key: null }, "Сохранённый ключ удалён."));
  // The status itself is loaded by app.js right after /health answers.
}
