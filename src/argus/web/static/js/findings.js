// "Findings" block: filter chips, search and finding cards.

import { byId, clear, el } from "./dom.js";
import { setI18n } from "./i18n.js";
import {
  CATEGORIES,
  SEVERITIES,
  filterFindings,
  locationLabel,
} from "./model.js";

export const MAX_RENDERED = 300;

function chip(group, value, labelKey) {
  const input = el("input", { attrs: { type: "checkbox", value, name: group, checked: true } });
  input.checked = true;
  return el("label", { className: `chip ${group}-${value}` }, [input, el("span", { i18n: labelKey })]);
}

/** Build the filter chips once; `onChange` is called whenever a filter changes. */
export function setupFilters(onChange) {
  const severity = byId("filter-severity");
  for (const key of SEVERITIES) severity.append(chip("sev", key, `sev.${key}`));
  const category = byId("filter-category");
  for (const key of CATEGORIES) category.append(chip("cat", key, `cat.${key}`));
  severity.addEventListener("change", onChange);
  category.addEventListener("change", onChange);
  byId("filter-query").addEventListener("input", onChange);
}

function checkedValues(containerId) {
  const inputs = byId(containerId).querySelectorAll("input[type=checkbox]");
  return new Set([...inputs].filter((i) => i.checked).map((i) => i.value));
}

export function currentFilters() {
  return {
    severities: checkedValues("filter-severity"),
    categories: checkedValues("filter-category"),
    query: byId("filter-query").value,
  };
}

function metaItem(labelKey, value) {
  return el("div", { className: "meta-item" }, [
    el("dt", { i18n: labelKey }),
    el("dd", {}, [value]),
  ]);
}

export function findingCard(f) {
  const status = f.verified
    ? el("span", { className: "tag tag-ok", i18n: "findings.verified" })
    : el("span", { className: "tag", i18n: "findings.unverified" });
  const body = [
    el("header", { className: "finding-head" }, [
      el("span", { className: `badge sev-${f.severity}`, i18n: `sev.${f.severity}` }),
      el("span", { className: "tag", i18n: `cat.${f.category}` }),
      status,
      f.title ? el("h3", { className: "finding-title", text: f.title }) : el("h3", { className: "finding-title", i18n: "common.untitled" }),
    ]),
    el("dl", { className: "finding-meta" }, [
      metaItem("findings.file", el("code", { text: locationLabel(f) })),
      f.ruleId ? metaItem("findings.rule", el("code", { text: f.ruleId })) : null,
      f.maskedSecret ? metaItem("findings.secret", el("code", { className: "secret", text: f.maskedSecret })) : null,
    ]),
  ];
  if (f.description) body.push(el("p", { className: "finding-desc", text: f.description }));
  if (f.snippet) body.push(el("pre", { className: "snippet" }, [el("code", { text: f.snippet })]));
  if (f.recommendation) {
    body.push(el("p", { className: "finding-fix" }, [
      el("strong", { i18n: "findings.fix" }),
      f.recommendation,
    ]));
  }
  return el("article", { className: `finding sev-${f.severity}`, attrs: { "data-finding-id": f.id } }, body);
}

/** Render the filtered findings; returns how many matched the filters. */
export function renderFindings(findings, filters) {
  const list = byId("finding-list");
  const matched = filterFindings(findings, filters);
  clear(list);
  list.append(...matched.slice(0, MAX_RENDERED).map(findingCard));
  if (findings.length === 0) {
    list.append(el("p", { className: "empty", i18n: "findings.none" }));
  } else if (matched.length === 0) {
    list.append(el("p", { className: "empty", i18n: "findings.noMatch" }));
  }
  const shown = Math.min(matched.length, MAX_RENDERED);
  if (matched.length > MAX_RENDERED) {
    setI18n(byId("findings-count"), "findings.countMore", { shown, matched: matched.length, total: findings.length });
  } else {
    setI18n(byId("findings-count"), "findings.count", { shown, total: findings.length });
  }
  return matched.length;
}
