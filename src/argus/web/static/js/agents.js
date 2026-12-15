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
import { agentCounts, agentItems, shannonKey, warningTexts } from "./agents_model.js";
import { byId, clear, el, setText } from "./dom.js";
import { setI18n, t } from "./i18n.js";

const view = { getRequest: null, busy: false };

// Every text below is set from a dictionary key (setI18n / el({i18n})), so the
// language switch re-translates cards in place and keeps patch/feedback state.

function message(kind, key) {
  const node = byId("agents-message");
  node.dataset.kind = kind;
  setI18n(node, key);
}

/** Error status on `node`: the API's own message key, or `fallbackKey`. */
function showError(node, error, fallbackKey) {
  node.dataset.kind = "error";
  if (error instanceof ApiError) setI18n(node, error.key, error.params);
  else setI18n(node, fallbackKey);
}

async function refreshExperience() {
  try {
    const body = await fetchExperience();
    const e = body.experience ?? {};
    setI18n(byId("agents-memory"), "agents.memory", {
      cases: e.cases ?? 0,
      confirmed: e.user_confirmed ?? 0,
      falsePositive: e.user_false_positive ?? 0,
      applied: e.patches_applied ?? 0,
    });
  } catch {
    setText(byId("agents-memory"), "");
  }
}

async function refreshShannon() {
  try {
    setI18n(byId("agents-shannon"), shannonKey(await fetchShannonStatus()));
  } catch {
    setI18n(byId("agents-shannon"), shannonKey(null));
  }
}

function patchBlock(item) {
  const p = item.patch;
  const status = el("p", { className: "scan-message", attrs: { role: "status" } });
  const apply = el("button", { className: "primary", i18n: "agents.apply", attrs: { type: "button" } });
  const revert = el("button", { i18n: "agents.revert", attrs: { type: "button", hidden: true } });
  apply.addEventListener("click", async () => {
    const ok = globalThis.confirm(t("agents.confirmApply", { path: item.filePath }));
    if (!ok) return;
    apply.disabled = true;
    try {
      const res = await applyPatch(p.id);
      status.dataset.kind = "ok";
      setI18n(status, res.rebased ? "agents.appliedRebased" : "agents.applied");
      revert.hidden = false;
      refreshExperience();
    } catch (error) {
      apply.disabled = false;
      showError(status, error, "agents.applyFailed");
    }
  });
  revert.addEventListener("click", async () => {
    if (!globalThis.confirm(t("agents.confirmRevert", { path: item.filePath }))) return;
    revert.disabled = true;
    try {
      await revertPatch(p.id);
      status.dataset.kind = "ok";
      setI18n(status, "agents.reverted");
      revert.hidden = true;
      apply.disabled = false;
    } catch (error) {
      revert.disabled = false;
      showError(status, error, "agents.revertFailed");
    }
  });
  const children = [
    el("p", { className: "finding-fix" }, [el("strong", { i18n: "agents.patchBlue" }), p.description]),
    el("pre", { className: "snippet diff" }, [el("code", { text: p.diff })]),
  ];
  if (p.risks.length) {
    children.push(el("ul", { className: "plain risks" }, p.risks.map((r) => el("li", { i18n: "agents.risk", args: { risk: r } }))));
  }
  children.push(
    el("p", { className: `tag assess-${item.assessment}` }, ["Analyst: ", el("span", { i18n: `assess.${item.assessment}` })]),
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
      setI18n(note, verdict === "confirmed" ? "agents.markedConfirmed" : "agents.markedFalse");
      refreshExperience();
    } catch (error) {
      showError(note, error, "agents.markFailed");
    }
  };
  const yes = el("button", { className: "link-button", i18n: "agents.real", attrs: { type: "button" } });
  const no = el("button", { className: "link-button", i18n: "agents.falsePositive", attrs: { type: "button" } });
  yes.addEventListener("click", () => send("confirmed"));
  no.addEventListener("click", () => send("false_positive"));
  return el("div", { className: "feedback" }, [yes, no, note]);
}

export function agentCard(item) {
  const tags = [
    el("span", { className: `badge sev-${item.severity}`, i18n: `sev.${item.severity}` }),
    el("span", { className: "tag", i18n: item.vectorKey }),
    el("span", { className: `tag verdict-${item.verdict}`, i18n: `verdict.${item.verdict}` }),
  ];
  if (item.sourceKey) tags.push(el("span", { className: "tag", i18n: item.sourceKey }));
  if (item.cwe) tags.push(el("span", { className: "tag", text: item.cwe }));
  if (item.fromMemory) tags.push(el("span", { className: "tag", i18n: "agents.fromMemory" }));
  if (item.testContext) tags.push(el("span", { className: "tag", i18n: "agents.testContext" }));
  const title = item.title
    ? el("h3", { className: "finding-title", text: item.title })
    : el("h3", { className: "finding-title", i18n: "common.untitled" });
  const body = [
    el("header", { className: "finding-head" }, [...tags, title]),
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
  setI18n(byId("agents-count"), "agents.count", {
    total: counts.total,
    confirmed: counts.confirmed,
    falsePositive: counts.false_positive,
    needsReview: counts.needs_review,
    patches: counts.patches,
  });
  renderWarnings("agents-warnings", body.report?.warnings);
  const list = byId("agents-list");
  clear(list);
  list.append(...items.slice(0, 300).map(agentCard));
  if (!items.length) list.append(el("p", { className: "empty", i18n: "agents.empty" }));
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
    message("error", "agents.needPath");
    return;
  }
  view.busy = true;
  byId("agents-run").disabled = true;
  message("info", "agents.running");
  try {
    render(await runAgents(request));
    message("ok", "agents.done");
    refreshExperience();
  } catch (error) {
    showError(byId("agents-message"), error, "agents.runFailed");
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
