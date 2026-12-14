// "Red / Blue / Analyst" block: run the agents, review hypotheses, verdicts and
// patch previews, apply/revert a patch after an explicit confirmation.

import {
  ApiError,
  applyPatch,
  fetchExperience,
  fetchShannonStatus,
  revertPatch,
  runAgents,
  sendFeedback,
} from "./api.js";
import { ASSESSMENT_LABELS, VERDICT_LABELS, agentCounts, agentItems, shannonText, warningTexts } from "./agents_model.js";
import { byId, clear, el, setText } from "./dom.js";
import { SEVERITY_LABELS } from "./model.js";

const view = { getRequest: null, busy: false };

function message(kind, text) {
  const node = byId("agents-message");
  node.dataset.kind = kind;
  setText(node, text);
}

function errorText(error, fallback) {
  return error instanceof ApiError ? error.message : fallback;
}

async function refreshExperience() {
  try {
    const body = await fetchExperience();
    const e = body.experience ?? {};
    setText(
      byId("agents-memory"),
      `Память опыта: ${e.cases ?? 0} случаев, подтверждено вами: ${e.user_confirmed ?? 0}, ` +
        `ложных: ${e.user_false_positive ?? 0}, применено патчей: ${e.patches_applied ?? 0}.`,
    );
  } catch {
    setText(byId("agents-memory"), "");
  }
}

async function refreshShannon() {
  try {
    setText(byId("agents-shannon"), shannonText(await fetchShannonStatus()));
  } catch {
    setText(byId("agents-shannon"), shannonText(null));
  }
}

function patchBlock(item) {
  const p = item.patch;
  const status = el("p", { className: "scan-message", attrs: { role: "status" } });
  const apply = el("button", { className: "primary", text: "Применить патч", attrs: { type: "button" } });
  const revert = el("button", { text: "Откатить", attrs: { type: "button", hidden: true } });
  apply.addEventListener("click", async () => {
    const ok = globalThis.confirm(
      `Изменить файл ${item.filePath} на диске?\n\nПеред записью ARGUS заново проверит путь и сохранит резервную копию в профиле.`,
    );
    if (!ok) return;
    apply.disabled = true;
    try {
      const res = await applyPatch(p.id);
      status.dataset.kind = "ok";
      setText(status, res.rebased ? "Патч применён (перенесён на изменённый файл)." : "Патч применён.");
      revert.hidden = false;
      refreshExperience();
    } catch (error) {
      apply.disabled = false;
      status.dataset.kind = "error";
      setText(status, errorText(error, "Не удалось применить патч."));
    }
  });
  revert.addEventListener("click", async () => {
    if (!globalThis.confirm(`Вернуть исходное содержимое ${item.filePath}?`)) return;
    revert.disabled = true;
    try {
      await revertPatch(p.id);
      status.dataset.kind = "ok";
      setText(status, "Изменение откатено из резервной копии.");
      revert.hidden = true;
      apply.disabled = false;
    } catch (error) {
      revert.disabled = false;
      status.dataset.kind = "error";
      setText(status, errorText(error, "Не удалось откатить патч."));
    }
  });
  const children = [
    el("p", { className: "finding-fix" }, [el("strong", { text: "Патч (Blue): " }), p.description]),
    el("pre", { className: "snippet diff" }, [el("code", { text: p.diff })]),
  ];
  if (p.risks.length) {
    children.push(el("ul", { className: "plain risks" }, p.risks.map((r) => el("li", { text: `Риск: ${r}` }))));
  }
  children.push(
    el("p", { className: `tag assess-${item.assessment}`, text: `Analyst: ${ASSESSMENT_LABELS[item.assessment]}` }),
  );
  for (const reason of item.patchReasons) children.push(el("p", { className: "hint", text: reason }));
  if (item.assessment !== "reject") children.push(el("div", { className: "actions" }, [apply, revert, status]));
  return el("div", { className: "patch" }, children);
}

function feedbackButtons(item) {
  const note = el("span", { className: "hint" });
  const send = async (verdict) => {
    try {
      await sendFeedback({ fingerprint: item.fingerprint, verdict, vector: item.vector });
      setText(note, verdict === "confirmed" ? "Запомнено как подтверждённое." : "Запомнено как ложное срабатывание.");
      refreshExperience();
    } catch (error) {
      setText(note, errorText(error, "Не удалось сохранить отметку."));
    }
  };
  const yes = el("button", { className: "link-button", text: "Это реальная проблема", attrs: { type: "button" } });
  const no = el("button", { className: "link-button", text: "Ложное срабатывание", attrs: { type: "button" } });
  yes.addEventListener("click", () => send("confirmed"));
  no.addEventListener("click", () => send("false_positive"));
  return el("div", { className: "feedback" }, [yes, no, note]);
}

export function agentCard(item) {
  const tags = [
    el("span", { className: `badge sev-${item.severity}`, text: SEVERITY_LABELS[item.severity] }),
    el("span", { className: "tag", text: item.vectorLabel }),
    el("span", { className: `tag verdict-${item.verdict}`, text: VERDICT_LABELS[item.verdict] }),
  ];
  if (item.source) tags.push(el("span", { className: "tag", text: item.source }));
  if (item.cwe) tags.push(el("span", { className: "tag", text: item.cwe }));
  if (item.fromMemory) tags.push(el("span", { className: "tag", text: "из памяти" }));
  if (item.testContext) tags.push(el("span", { className: "tag", text: "тест/фикстура" }));
  const body = [
    el("header", { className: "finding-head" }, [...tags, el("h3", { className: "finding-title", text: item.title })]),
    el("p", { className: "meta" }, [el("code", { text: `${item.filePath}:${item.line}` })]),
  ];
  if (item.description) body.push(el("p", { className: "finding-desc", text: item.description }));
  if (item.evidence) body.push(el("pre", { className: "snippet" }, [el("code", { text: item.evidence })]));
  for (const reason of item.reasons) body.push(el("p", { className: "hint", text: `Analyst: ${reason}` }));
  if (item.patch) body.push(patchBlock(item));
  body.push(feedbackButtons(item));
  return el("article", { className: `finding sev-${item.severity}`, attrs: { "data-hypothesis-id": item.id } }, body);
}

function render(body) {
  const items = agentItems(body.report);
  const counts = agentCounts(items);
  setText(
    byId("agents-count"),
    `Гипотез: ${counts.total}, подтверждено: ${counts.confirmed}, ложных: ${counts.false_positive}, ` +
      `нужна проверка: ${counts.needs_review}, предложено патчей: ${counts.patches}. Файлы не изменены.`,
  );
  renderWarnings("agents-warnings", body.report?.warnings);
  const list = byId("agents-list");
  clear(list);
  list.append(...items.slice(0, 300).map(agentCard));
  if (!items.length) list.append(el("p", { className: "empty", text: "Агенты не нашли рисков." }));
}

/** Show limit warnings in a list element; hides it when there are none. */
export function renderWarnings(id, warnings) {
  const node = byId(id);
  clear(node);
  const texts = warningTexts(warnings);
  node.append(...texts.map((t) => el("li", { text: t })));
  node.hidden = texts.length === 0;
}

async function onRun() {
  if (view.busy) return;
  const request = view.getRequest();
  if (!request) {
    message("error", "Укажите папку в форме «Запуск проверки».");
    return;
  }
  view.busy = true;
  byId("agents-run").disabled = true;
  message("info", "Red, Blue и Analyst анализируют код…");
  try {
    render(await runAgents(request));
    message("ok", "Готово. Патчи показаны как предпросмотр, на диск ничего не записано.");
    refreshExperience();
  } catch (error) {
    message("error", errorText(error, "Не удалось запустить агентов."));
  } finally {
    view.busy = false;
    byId("agents-run").disabled = false;
  }
}

/** `getRequest()` returns `{path, llm, filters?}` from the scan form, or null. */
export function initAgents({ getRequest }) {
  view.getRequest = getRequest;
  byId("agents-run").addEventListener("click", onRun);
  refreshExperience();
  refreshShannon();
}
