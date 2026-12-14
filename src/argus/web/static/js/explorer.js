// "Папки для проверки": grant access to folders and pick a project in a live explorer.
//
// Nothing is cached: every open/refresh asks GET /api/v1/browse, which reads the
// disk on the server. The list is refreshed by the "Обновить список" button and
// automatically when the tab becomes visible again or the window regains focus.

import {
  ApiError,
  addRoot,
  browseFolder,
  fetchRoots,
  fetchSettings,
  fetchSuggestions,
  removeRoot,
  saveSettings,
} from "./api.js";
import { byId, clear, el, setText } from "./dom.js";
import { filterEntries, formatModified, normalizeListing, normalizeRoots, pluralFolders, shouldAutoRefresh } from "./folders.js";

const view = {
  roots: [],
  needsSetup: false,
  bannerOpen: false,
  listing: normalizeListing(null),
  showHidden: false,
  loading: false,
  scanning: false,
  lastRefreshAt: null,
  scanHandler: () => {},
};

function message(id, kind, text) {
  const node = byId(id);
  node.dataset.kind = kind;
  setText(node, text);
}

function errorText(error, fallback) {
  return error instanceof ApiError ? error.message : fallback;
}

// --------------------------------------------------------------------------- roots
function renderRoots() {
  const list = byId("roots-list");
  clear(list);
  for (const root of view.roots) {
    const open = el("button", {
      className: "root",
      text: root.path,
      attrs: {
        type: "button",
        title: root.available ? "Открыть в проводнике" : "Папка не найдена на этом компьютере",
        disabled: !root.available,
        "data-source": root.source,
      },
    });
    open.addEventListener("click", () => openFolder(root.path));
    const badge = el("span", {
      className: `root-source${root.available ? "" : " root-missing"}`,
      text: root.available ? (root.source === "user" ? "вы" : "сервер") : "недоступна",
    });
    const item = el("li", { className: "root-item" }, [open, badge]);
    if (root.removable) {
      const remove = el("button", {
        className: "root-remove",
        text: "×",
        attrs: { type: "button", title: "Убрать доступ", "aria-label": `Убрать доступ к ${root.path}` },
      });
      remove.addEventListener("click", () => revoke(root.path));
      item.append(remove);
    }
    list.append(item);
  }
  setText(
    byId("roots-hint-text"),
    view.roots.length
      ? "Разрешённые папки: ARGUS может открывать и сканировать только их и вложенные папки."
      : "Пока нет разрешённых папок. Разрешите доступ, чтобы выбрать проект.",
  );
}

function setBannerVisible(visible) {
  byId("access-banner").hidden = !visible;
  byId("access-open").hidden = visible;
  if (visible) loadSuggestions();
}

export async function loadRoots() {
  try {
    const data = normalizeRoots(await fetchRoots());
    view.roots = data.roots;
    view.needsSetup = data.needsSetup;
    setText(byId("state-file"), data.stateFile);
    renderRoots();
    setBannerVisible(view.needsSetup || view.bannerOpen);
    return true;
  } catch (error) {
    message("access-message", "error", errorText(error, "Не удалось загрузить список папок."));
    return false;
  }
}

async function loadSuggestions() {
  const box = byId("suggestions");
  try {
    const body = await fetchSuggestions();
    const items = Array.isArray(body.suggestions) ? body.suggestions : [];
    clear(box);
    for (const item of items) {
      if (typeof item?.path !== "string" || typeof item?.label !== "string") continue;
      const button = el("button", {
        className: "suggestion",
        attrs: { type: "button", title: item.path, "data-kind": String(item.kind ?? ""), disabled: item.granted === true },
      }, [
        el("span", { className: "suggestion-label", text: item.label }),
        el("span", { className: "suggestion-path", text: item.path }),
        el("span", { className: "suggestion-action", text: item.granted ? "Доступ есть" : "Разрешить доступ" }),
      ]);
      button.addEventListener("click", () => grant(item.path));
      box.append(button);
    }
  } catch (error) {
    clear(box);
    message("access-message", "error", errorText(error, "Не удалось получить список папок компьютера."));
  }
}

async function grant(path) {
  const value = String(path ?? "").trim();
  if (!value) {
    message("access-message", "error", "Укажите путь к папке.");
    return;
  }
  message("access-message", "info", "Разрешаю доступ…");
  try {
    const body = await addRoot(value);
    const added = typeof body?.root?.path === "string" ? body.root.path : value;
    message("access-message", "ok", `Доступ разрешён: ${added}`);
    byId("custom-root").value = "";
    view.bannerOpen = false;
    await loadRoots();
    await openFolder(added);
  } catch (error) {
    message("access-message", "error", errorText(error, "Не удалось разрешить доступ."));
  }
}

async function revoke(path) {
  try {
    await removeRoot(path);
    message("access-message", "ok", `Доступ убран: ${path}`);
    await loadRoots();
    await refresh();
  } catch (error) {
    message("access-message", "error", errorText(error, "Не удалось убрать доступ."));
  }
}

// ------------------------------------------------------------------------ explorer
function renderCrumbs() {
  const nav = byId("breadcrumbs");
  clear(nav);
  const all = el("button", { className: "crumb", text: "Все папки", attrs: { type: "button" } });
  all.addEventListener("click", () => openFolder(null));
  nav.append(all);
  for (const crumb of view.listing.breadcrumbs) {
    nav.append(el("span", { className: "crumb-sep", text: "›", attrs: { "aria-hidden": "true" } }));
    const isCurrent = crumb.path === view.listing.current;
    const button = el("button", {
      className: "crumb",
      text: crumb.name,
      attrs: { type: "button", title: crumb.path, "aria-current": isCurrent ? "page" : null },
    });
    button.addEventListener("click", () => openFolder(crumb.path));
    nav.append(button);
  }
}

function renderEntries() {
  const list = byId("explorer-list");
  clear(list);
  const shown = filterEntries(view.listing.entries, byId("explorer-filter").value);
  for (const entry of shown) {
    const open = el("button", { className: "folder-open", attrs: { type: "button", title: entry.path } }, [
      el("span", { className: "folder-icon", text: "▸", attrs: { "aria-hidden": "true" } }),
      el("span", { className: "folder-name", text: entry.name }),
      el("span", { className: "folder-date", text: formatModified(entry.modified_at) }),
    ]);
    open.addEventListener("click", () => openFolder(entry.path));
    const scan = el("button", {
      className: "folder-scan",
      text: "Выбрать и сканировать",
      attrs: { type: "button", disabled: view.scanning, "aria-label": `Выбрать и сканировать ${entry.name}` },
    });
    scan.addEventListener("click", () => view.scanHandler(entry.path));
    list.append(el("li", { className: "folder-row" }, [open, scan]));
  }
  if (!shown.length) {
    const text = view.listing.entries.length
      ? "Нет папок с таким именем."
      : view.listing.current === null
        ? "Нет разрешённых папок. Разрешите доступ выше."
        : "Вложенных папок нет. Эту папку можно сканировать целиком.";
    list.append(el("li", { className: "empty", text }));
  }
  const total = view.listing.entries.length;
  const time = view.lastRefreshAt ? new Date(view.lastRefreshAt).toLocaleTimeString("ru-RU") : "";
  const parts = [`${pluralFolders(total)}${view.listing.truncated ? " (показаны первые)" : ""}`];
  if (shown.length !== total) parts.push(`показано ${shown.length}`);
  if (time) parts.push(`обновлено в ${time}`);
  setText(byId("explorer-status"), parts.join(" · "));
}

function renderListing() {
  const { current, parent } = view.listing;
  renderCrumbs();
  setText(byId("explorer-current"), current ?? "Выберите разрешённую папку");
  byId("explorer-up").disabled = current === null;
  byId("explorer-up").dataset.target = parent ?? "";
  byId("explorer-scan").disabled = current === null || view.scanning;
  renderEntries();
}

export async function openFolder(path, { remember = true, quiet = false } = {}) {
  view.loading = true;
  byId("explorer").setAttribute("aria-busy", "true");
  try {
    const body = await browseFolder(path, view.showHidden);
    view.listing = normalizeListing(body);
    view.lastRefreshAt = Date.now();
    renderListing();
    if (!quiet) message("explorer-message", "info", "");
    if (remember) saveSettings({ last_browse_path: view.listing.current }).catch(() => {});
    return true;
  } catch (error) {
    message("explorer-message", "error", errorText(error, "Не удалось открыть папку."));
    if (path !== null && error instanceof ApiError && [403, 404].includes(error.status)) {
      // The folder vanished or access was revoked: fall back to the root list.
      await openFolder(null, { remember, quiet: true });
    }
    return false;
  } finally {
    view.loading = false;
    byId("explorer").setAttribute("aria-busy", "false");
  }
}

export function refresh() {
  return openFolder(view.listing.current, { remember: false });
}

function autoRefresh() {
  if (document.visibilityState === "hidden") return;
  if (!shouldAutoRefresh(view.lastRefreshAt, Date.now(), view.loading || view.scanning)) return;
  loadRoots();
  refresh();
}

export function setExplorerBusy(busy) {
  view.scanning = busy;
  byId("explorer-scan").disabled = busy || view.listing.current === null;
  for (const button of document.querySelectorAll("#explorer-list .folder-scan")) button.disabled = busy;
}

export async function initFolderAccess({ onScan }) {
  view.scanHandler = onScan;
  byId("access-open").addEventListener("click", () => {
    view.bannerOpen = true;
    setBannerVisible(true);
    byId("custom-root").focus();
  });
  byId("access-close").addEventListener("click", () => {
    view.bannerOpen = false;
    setBannerVisible(false);
  });
  byId("custom-root-form").addEventListener("submit", (event) => {
    event.preventDefault();
    grant(byId("custom-root").value);
  });
  byId("explorer-up").addEventListener("click", () => openFolder(byId("explorer-up").dataset.target || null));
  byId("explorer-refresh").addEventListener("click", () => {
    loadRoots();
    refresh();
  });
  byId("explorer-scan").addEventListener("click", () => {
    if (view.listing.current) view.scanHandler(view.listing.current);
  });
  byId("explorer-filter").addEventListener("input", renderEntries);
  byId("explorer-hidden").addEventListener("change", (event) => {
    view.showHidden = event.target.checked;
    saveSettings({ show_hidden: view.showHidden }).catch(() => {});
    refresh();
  });
  document.addEventListener("visibilitychange", autoRefresh);
  window.addEventListener("focus", autoRefresh);

  let last = null;
  try {
    const { settings } = await fetchSettings();
    view.showHidden = settings?.show_hidden === true;
    last = typeof settings?.last_browse_path === "string" ? settings.last_browse_path : null;
  } catch {
    // Preferences are optional; the explorer works without them.
  }
  byId("explorer-hidden").checked = view.showHidden;
  if (!(await loadRoots())) return;
  if (!(last && (await openFolder(last, { remember: false, quiet: true })))) {
    await openFolder(null, { remember: false, quiet: true });
    message("explorer-message", "info", "");
  }
}
