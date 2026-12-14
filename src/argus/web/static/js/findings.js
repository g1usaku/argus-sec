// "Находки" block: filter chips, search and finding cards.

import { byId, clear, el, setText } from "./dom.js";
import {
  CATEGORIES,
  CATEGORY_LABELS,
  SEVERITIES,
  SEVERITY_LABELS,
  filterFindings,
  locationLabel,
} from "./model.js";

export const MAX_RENDERED = 300;

function chip(group, value, label) {
  const input = el("input", { attrs: { type: "checkbox", value, name: group, checked: true } });
  input.checked = true;
  return el("label", { className: `chip ${group}-${value}` }, [input, el("span", { text: label })]);
}

/** Build the filter chips once; `onChange` is called whenever a filter changes. */
export function setupFilters(onChange) {
  const severity = byId("filter-severity");
  for (const key of SEVERITIES) severity.append(chip("sev", key, SEVERITY_LABELS[key]));
  const category = byId("filter-category");
  for (const key of CATEGORIES) category.append(chip("cat", key, CATEGORY_LABELS[key]));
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

function metaItem(label, value) {
  return el("div", { className: "meta-item" }, [
    el("dt", { text: label }),
    el("dd", {}, [value]),
  ]);
}

export function findingCard(f) {
  const status = f.verified
    ? el("span", { className: "tag tag-ok", text: "проверено" })
    : el("span", { className: "tag", text: "не проверено" });
  const body = [
    el("header", { className: "finding-head" }, [
      el("span", { className: `badge sev-${f.severity}`, text: SEVERITY_LABELS[f.severity] }),
      el("span", { className: "tag", text: CATEGORY_LABELS[f.category] }),
      status,
      el("h3", { className: "finding-title", text: f.title }),
    ]),
    el("dl", { className: "finding-meta" }, [
      metaItem("Файл", el("code", { text: locationLabel(f) })),
      f.ruleId ? metaItem("Правило", el("code", { text: f.ruleId })) : null,
      f.maskedSecret ? metaItem("Секрет", el("code", { className: "secret", text: f.maskedSecret })) : null,
    ]),
  ];
  if (f.description) body.push(el("p", { className: "finding-desc", text: f.description }));
  if (f.snippet) body.push(el("pre", { className: "snippet" }, [el("code", { text: f.snippet })]));
  if (f.recommendation) {
    body.push(el("p", { className: "finding-fix" }, [
      el("strong", { text: "Как исправить: " }),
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
    list.append(el("p", { className: "empty", text: "Находок нет. Отличный результат." }));
  } else if (matched.length === 0) {
    list.append(el("p", { className: "empty", text: "Ничего не найдено по выбранным фильтрам." }));
  }
  const shown = Math.min(matched.length, MAX_RENDERED);
  setText(
    byId("findings-count"),
    matched.length > MAX_RENDERED
      ? `Показано ${shown} из ${matched.length} (всего ${findings.length}). Уточните фильтры или скачайте JSON.`
      : `Показано ${shown} из ${findings.length}.`,
  );
  return matched.length;
}
