// "Сводка" block: severity cards, categories, verification and file stats.

import { byId, clear, el, setText } from "./dom.js";
import { skippedByReason, summaryModel } from "./model.js";

function severityCards(model) {
  const cards = model.severities.map(({ key, label, count }) =>
    el("div", { className: `card sev-${key}`, attrs: { "data-severity": key } }, [
      el("span", { className: "card-count", text: count }),
      el("span", { className: "card-label", text: label }),
    ]));
  cards.push(el("div", { className: "card card-total" }, [
    el("span", { className: "card-count", text: model.total }),
    el("span", { className: "card-label", text: "Total" }),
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
  setText(
    byId("verified-text"),
    model.total
      ? `Проверено: ${model.verified} из ${model.total} (${model.verifiedPercent}%), не проверено: ${model.unverified}.`
      : "Находок нет.",
  );

  setText(byId("files-text"), `Собрано: ${model.filesCollected}, пропущено: ${model.filesSkipped}.`);
  const skipped = byId("skipped-list");
  clear(skipped);
  for (const { label, count } of skippedByReason(report?.skipped_files)) {
    skipped.append(el("li", { text: `${label}: ${count}` }));
  }

  const parts = [
    `Цель: ${typeof report?.target_path === "string" ? report.target_path : "?"}`,
    model.llmEnabled ? "режим: детерминированный + LLM" : "режим: детерминированный",
  ];
  if (typeof report?.generated_at === "string") {
    const when = new Date(report.generated_at);
    if (!Number.isNaN(when.getTime())) parts.push(`время: ${when.toLocaleString("ru-RU")}`);
  }
  setText(byId("results-meta"), parts.join(" · "));
  return model;
}
