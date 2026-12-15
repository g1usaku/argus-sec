// Unit tests for the EN / RU switch: dictionary completeness, default language,
// persistence and texts that follow the switch.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { ApiError, describeError, errorKey, validatePath } from "../../src/argus/web/static/js/api.js";
import { VERDICT_LABELS, agentItems, shannonText } from "../../src/argus/web/static/js/agents_model.js";
import { pluralFolders, suggestionLabel } from "../../src/argus/web/static/js/folders.js";
import {
  DEFAULT_LANG,
  I18N,
  LANG_KEY,
  getLang,
  hasKey,
  loadLang,
  locale,
  onLangChange,
  setLang,
  t,
} from "../../src/argus/web/static/js/i18n.js";
import { llmView } from "../../src/argus/web/static/js/llm.js";
import { SEVERITY_LABELS, normalizeFinding } from "../../src/argus/web/static/js/model.js";

const STATIC = new URL("../../src/argus/web/static/", import.meta.url);

function fakeStorage(initial = {}) {
  const data = new Map(Object.entries(initial));
  return {
    getItem: (k) => (data.has(k) ? data.get(k) : null),
    setItem: (k, v) => data.set(k, String(v)),
    data,
  };
}

function withStorage(storage, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", { value: storage, configurable: true, writable: true });
  try {
    return fn();
  } finally {
    if (descriptor) Object.defineProperty(globalThis, "localStorage", descriptor);
    else delete globalThis.localStorage;
  }
}

const placeholders = (value) =>
  JSON.stringify(value).match(/\{\w+\}/g)?.sort().filter((p, i, all) => all.indexOf(p) === i) ?? [];

test("English and Russian have the same keys and placeholders", () => {
  const en = Object.keys(I18N.en).sort();
  const ru = Object.keys(I18N.ru).sort();
  assert.deepEqual(ru, en);
  for (const key of en) {
    assert.deepEqual(placeholders(I18N.ru[key]), placeholders(I18N.en[key]), key);
    assert.notEqual(String(I18N.en[key]).trim(), "", key);
  }
});

test("every data-i18n key in index.html exists in the dictionary", () => {
  const html = readFileSync(new URL("index.html", STATIC), "utf8");
  const keys = [...html.matchAll(/data-i18n(?:-placeholder|-title|-aria-label)?="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(keys.length > 40, `only ${keys.length} tagged strings`);
  for (const key of keys) assert.ok(hasKey(key), key);
  assert.match(html, /<html lang="en">/);
  assert.match(html, /id="lang-switch"/);
  assert.match(html, /data-lang="en"[^>]*>EN</);
  assert.match(html, /data-lang="ru"[^>]*>RU</);
});

test("every literal key used by the JS modules exists", () => {
  const files = ["app.js", "agents.js", "agents_model.js", "api.js", "explorer.js", "findings.js", "folders.js", "llm.js", "model.js", "summary.js"];
  const used = new Set();
  for (const file of files) {
    const source = readFileSync(new URL(`js/${file}`, STATIC), "utf8");
    for (const m of source.matchAll(/["'`]((?:status|access|suggest|explorer|scan|llm|results|summary|agents|findings|common|path|err|shannon)\.[A-Za-z0-9_.-]+)["'`]/g)) {
      used.add(m[1]);
    }
    assert.doesNotMatch(source, /[А-Яа-яЁё]/, `${file} still has hard-coded Russian text`);
  }
  assert.ok(used.size > 80, `only ${used.size} keys found`);
  for (const key of used) assert.ok(hasKey(key), key);
});

test("English is the default and only en/ru are accepted", () => {
  assert.equal(DEFAULT_LANG, "en");
  withStorage(fakeStorage(), () => assert.equal(loadLang(), "en"));
  withStorage(fakeStorage({ [LANG_KEY]: "de" }), () => assert.equal(loadLang(), "en"));
  withStorage(fakeStorage({ [LANG_KEY]: "ru" }), () => assert.equal(loadLang(), "ru"));
  withStorage(null, () => assert.equal(loadLang(), "en"));
  assert.equal(getLang(), "en");
});

test("setLang persists to localStorage[argus_lang] and notifies listeners", () => {
  const storage = fakeStorage();
  const seen = [];
  const off = onLangChange((lang) => seen.push(lang));
  try {
    withStorage(storage, () => {
      setLang("ru");
      assert.equal(storage.data.get(LANG_KEY), "ru");
      setLang("ru"); // no change, no second notification
      setLang("xx"); // unknown -> English
      assert.equal(storage.data.get(LANG_KEY), "en");
    });
  } finally {
    off();
    setLang("en");
  }
  assert.deepEqual(seen, ["ru", "en"]);
});

test("texts follow the current language", () => {
  setLang("en");
  assert.equal(t("status.online"), "Server is up");
  assert.equal(t("scan.done", { count: 1 }), "Done: 1 finding.");
  assert.equal(t("scan.done", { count: 14 }), "Done: 14 findings.");
  assert.equal(pluralFolders(1), "1 folder");
  assert.equal(pluralFolders(3), "3 folders");
  assert.equal(SEVERITY_LABELS.high, "High");
  assert.equal(VERDICT_LABELS.false_positive, "false positive");
  assert.equal(normalizeFinding({}).title, "Untitled");
  assert.equal(agentItems({ hypotheses: [{ id: "H", vector: "sql_injection" }] })[0].vectorLabel, "SQL injection");
  assert.match(shannonText(null), /status unknown/);
  assert.equal(llmView({ enabled: true, has_api_key: true }).header, "LLM: on");
  assert.equal(locale(), "en-US");
  assert.match(validatePath(" "), /Enter a folder path/);
  assert.match(describeError(429), /Another scan is running/);
  assert.equal(suggestionLabel({ kind: "home", label: "Домашняя папка", path: "/home/me" }), "Home folder");
  assert.equal(suggestionLabel({ kind: "drive", label: "Диск C:", path: "C:\\" }), "Drive C:");
  assert.equal(suggestionLabel({ kind: "drive", label: "Корень диска /", path: "/" }), "Disk root /");

  setLang("ru");
  try {
    assert.equal(t("status.online"), "Сервер доступен");
    assert.equal(SEVERITY_LABELS.high, "Высокая");
    assert.equal(pluralFolders(21), "21 папка");
    assert.equal(llmView({ enabled: true, has_api_key: true }).header, "LLM: включен");
    assert.equal(suggestionLabel({ kind: "home", label: "x", path: "/home/me" }), "Домашняя папка");
    assert.equal(locale(), "ru-RU");
  } finally {
    setLang("en");
  }
});

test("ApiError messages are translated when read, so a switch updates them", () => {
  const { key, params } = errorKey(422, [{ msg: "path too long" }]);
  const error = new ApiError(422, key, null, params);
  setLang("en");
  assert.equal(error.message, "Invalid request: path too long.");
  setLang("ru");
  try {
    assert.equal(error.message, "Некорректный запрос: path too long.");
  } finally {
    setLang("en");
  }
  assert.equal(new ApiError(418, "err.unexpected", null, { status: 418 }).message, "Unexpected server response (418).");
});

test("unknown keys fall back to English, then to the key", () => {
  assert.equal(t("no.such.key"), "no.such.key");
  assert.equal(t("status.version", { version: "1.2" }), "version 1.2");
  assert.equal(t("status.version"), "version {version}");
});
