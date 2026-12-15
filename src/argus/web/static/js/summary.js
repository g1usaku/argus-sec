// "Summary" block: severity cards, categories, verification and file stats.

import { byId, clear, el, setText } from "./dom.js";
import { locale, setI18n, t } from "./i18n.js";
import { skippedByReason, summaryModel } from "./model.js";

function severityCards(model) {
  const cards = model.severities.map(({ key, label, count }) =>
    el("div", { className: `card sev-${key}`, attrs: { "data-severity": key } }, [
      el("span", { className: "card-count", text: count }),
      el("span", { className: "card-label", text: label }),
    ]));
  cards.push(el("div", { className: "card card-total" }, [
    el("span", { className: "card-count", text: model.total }),
    el("span", { className: "card-label", i18n: "summary.total" }),
  ]));
  return cards;
}

function categoryRows(model) {
  return model.categories.map(({ key, label, count }) =>
    el("li", { className: `bar cat-${key}` }, [
      el("span", { className: "bar-label", text: label }),
      el("span", { className: "bar-count", text: count }),
    ]));
}

export function renderSummary(summary, report) {
  const model = summaryModel(summary);

  const cards = byId("severity-cards");
  clear(cards);
  cards.append(...severityCards(model));

  const categories = byId("category-list");
  clear(categories);
  categories.append(...categoryRows(model));

  byId("verified-progress").value = model.verifiedPercent;
  if (model.total) {
    setI18n(byId("verified-text"), "summary.verified", {
      verified: model.verified, total: model.total, percent: model.verifiedPercent, unverified: model.unverified,
    });
  } else {
    setI18n(byId("verified-text"), "summary.none");
  }

  setI18n(byId("files-text"), "summary.files", { collected: model.filesCollected, skipped: model.filesSkipped });
  const skipped = byId("skipped-list");
  clear(skipped);
  for (const { label, count } of skippedByReason(report?.skipped_files)) {
    skipped.append(el("li", { text: `${label}: ${count}` }));
  }

  const parts = [
    t("summary.target", { path: typeof report?.target_path === "string" ? report.target_path : "?" }),
    t(model.llmEnabled ? "summary.modeLlm" : "summary.mode"),
  ];
  if (typeof report?.generated_at === "string") {
    const when = new Date(report.generated_at);
    if (!Number.isNaN(when.getTime())) parts.push(t("summary.time", { time: when.toLocaleString(locale()) }));
  }
  setText(byId("results-meta"), parts.join(" · "));
  return model;
}
