// "Folders to scan": grant access to folders and pick a project in a live explorer.
//
// Nothing is cached: every open/refresh asks GET /api/v1/browse, which reads the
// disk on the server. The list is refreshed by the "Refresh list" button and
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
import {
  filterEntries,
  formatModified,
  normalizeListing,
  normalizeRoots,
  pluralFolders,
  shouldAutoRefresh,
  suggestionLabel,
} from "./folders.js";
import { locale, onLangChange, setI18n, t } from "./i18n.js";

const view = {
  roots: [],
  needsSetup: false,
  suggestions: [],
  rootsLoaded: false,
  bannerOpen: false,
  listing: normalizeListing(null),
  showHidden: false,
  loading: false,
  scanning: false,
  lastRefreshAt: null,
  scanHandler: () => {},
};

/** Status line from a dictionary key; an empty key clears it. */
function message(id, kind, key, params = null) {
  const node = byId(id);
  node.dataset.kind = kind;
  if (key) setI18n(node, key, params);
  else setText(node, "");
}

function errorMessage(id, error, fallbackKey) {
  if (error instanceof ApiError) message(id, "error", error.key, error.params);
  else message(id, "error", fallbackKey);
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
        title: t(root.available ? "access.rootOpen" : "access.rootMissing"),
        disabled: !root.available,
        "data-source": root.source,
      },
    });
    open.addEventListener("click", () => openFolder(root.path));
    const badge = el("span", {
      className: `root-source${root.available ? "" : " root-missing"}`,
      i18n: root.available ? (root.source === "user" ? "access.sourceUser" : "access.sourceServer") : "access.unavailable",
    });
    const item = el("li", { className: "root-item" }, [open, badge]);
    if (root.removable) {
      const remove = el("button", {
        className: "root-remove",
        text: "×",
        attrs: { type: "button", title: t("access.revoke"), "aria-label": t("access.revokeAria", { path: root.path }) },
      });
      remove.addEventListener("click", () => revoke(root.path));
      item.append(remove);
    }
    list.append(item);
  }
  setI18n(byId("roots-hint-text"), view.roots.length ? "access.rootsHintSome" : "access.rootsHintNone");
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
    view.rootsLoaded = true;
    setText(byId("state-file"), data.stateFile);
    renderRoots();
    setBannerVisible(view.needsSetup || view.bannerOpen);
    return true;
  } catch (error) {
    errorMessage("access-message", error, "access.loadFailed");
    return false;
  }
}

async function loadSuggestions() {
  const box = byId("suggestions");
  try {
    const body = await fetchSuggestions();
    view.suggestions = Array.isArray(body.suggestions) ? body.suggestions : [];
    renderSuggestions();
  } catch (error) {
    view.suggestions = [];
    clear(box);
    errorMessage("access-message", error, "access.suggestionsFailed");
  }
}

function renderSuggestions() {
  const box = byId("suggestions");
  clear(box);
  for (const item of view.suggestions) {
    if (typeof item?.path !== "string" || typeof item?.label !== "string") continue;
    const button = el("button", {
      className: "suggestion",
      attrs: { type: "button", title: item.path, "data-kind": String(item.kind ?? ""), disabled: item.granted === true },
    }, [
      el("span", { className: "suggestion-label", text: suggestionLabel(item) }),
      el("span", { className: "suggestion-path", text: item.path }),
      el("span", { className: "suggestion-action", i18n: item.granted ? "access.hasAccess" : "access.allow" }),
    ]);
    button.addEventListener("click", () => grant(item.path));
    box.append(button);
  }
}

async function grant(path) {
  const value = String(path ?? "").trim();
  if (!value) {
    message("access-message", "error", "path.empty");
    return;
  }
  message("access-message", "info", "access.granting");
  try {
    const body = await addRoot(value);
    const added = typeof body?.root?.path === "string" ? body.root.path : value;
    message("access-message", "ok", "access.granted", { path: added });
    byId("custom-root").value = "";
    view.bannerOpen = false;
    await loadRoots();
    await openFolder(added);
  } catch (error) {
    errorMessage("access-message", error, "access.grantFailed");
  }
}

async function revoke(path) {
  try {
    await removeRoot(path);
    message("access-message", "ok", "access.revoked", { path });
    await loadRoots();
    await refresh();
  } catch (error) {
    errorMessage("access-message", error, "access.revokeFailed");
  }
}

// ------------------------------------------------------------------------ explorer
function renderCrumbs() {
  const nav = byId("breadcrumbs");
  clear(nav);
  const all = el("button", { className: "crumb", i18n: "explorer.all", attrs: { type: "button" } });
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
      text: t("explorer.selectScan"),
      attrs: { type: "button", disabled: view.scanning, "aria-label": t("explorer.selectScanAria", { name: entry.name }) },
    });
    scan.addEventListener("click", () => view.scanHandler(entry.path));
    list.append(el("li", { className: "folder-row" }, [open, scan]));
  }
  if (!shown.length) {
    const key = view.listing.entries.length
      ? "explorer.noMatch"
      : view.listing.current === null
        ? "explorer.noRoots"
        : "explorer.noSubfolders";
    list.append(el("li", { className: "empty", i18n: key }));
  }
  const total = view.listing.entries.length;
  const time = view.lastRefreshAt ? new Date(view.lastRefreshAt).toLocaleTimeString(locale()) : "";
  const parts = [`${pluralFolders(total)}${view.listing.truncated ? t("explorer.truncated") : ""}`];
  if (shown.length !== total) parts.push(t("explorer.shown", { count: shown.length }));
  if (time) parts.push(t("explorer.updated", { time }));
  setText(byId("explorer-status"), parts.join(" · "));
}

function renderListing() {
  const { current, parent } = view.listing;
  renderCrumbs();
  if (current === null) setI18n(byId("explorer-current"), "explorer.pick");
  else setText(byId("explorer-current"), current);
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
    if (!quiet) message("explorer-message", "info", null);
    if (remember) saveSettings({ last_browse_path: view.listing.current }).catch(() => {});
    return true;
  } catch (error) {
    errorMessage("explorer-message", error, "explorer.openFailed");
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
  // Rows, badges and the status line carry translated titles/labels: rebuild them.
  onLangChange(() => {
    if (view.rootsLoaded) renderRoots();
    renderSuggestions();
    renderListing();
  });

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
    message("explorer-message", "info", null);
  }
}
