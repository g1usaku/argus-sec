// Safe DOM construction for the ARGUS panel.
//
// Every piece of report data reaches the page through textContent or text
// nodes, never through innerHTML/insertAdjacentHTML, so a snippet such as
// `<img src=x onerror=...>` is displayed as text and never parsed as HTML.
// Attributes are limited to a small allow-list (no on* handlers, no href/src).

import { t } from "./i18n.js";

const SAFE_ATTRIBUTE = /^(?:aria-[a-z-]+|data-[a-z-]+|role|title|type|value|for|id|name|tabindex|checked|disabled|hidden|max)$/;

export function isSafeAttribute(name) {
  return SAFE_ATTRIBUTE.test(String(name));
}

export function setSafeAttribute(node, name, value) {
  if (!isSafeAttribute(name)) {
    throw new Error(`attribute not allowed: ${name}`);
  }
  node.setAttribute(name, String(value));
}

/**
 * Create an element.
 * @param {string} tag
 * @param {{className?: string, text?: unknown, i18n?: string, args?: object, attrs?: Record<string, unknown>}} [options]
 *   `i18n` is a dictionary key: the text follows the language switch.
 * @param {Array<Node|string|null|undefined|false>} [children] strings become text nodes
 */
export function el(tag, options = {}, children = []) {
  const node = document.createElement(tag);
  if (options.className) node.className = options.className;
  if (options.text !== undefined && options.text !== null) node.textContent = String(options.text);
  if (options.i18n) {
    node.dataset.i18n = options.i18n;
    if (options.args) node.dataset.i18nArgs = JSON.stringify(options.args);
    node.textContent = t(options.i18n, options.args ?? null);
  }
  for (const [name, value] of Object.entries(options.attrs ?? {})) {
    if (value !== undefined && value !== null && value !== false) setSafeAttribute(node, name, value);
  }
  for (const child of children) {
    if (child !== null && child !== undefined && child !== false) node.append(child);
  }
  return node;
}

/** Plain (data or already translated) text: drops any i18n key so a switch keeps it. */
export function setText(node, value) {
  delete node.dataset.i18n;
  delete node.dataset.i18nArgs;
  node.textContent = value === undefined || value === null ? "" : String(value);
}

export function clear(node) {
  node.replaceChildren();
}

export function byId(id) {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing element #${id}`);
  return node;
}
