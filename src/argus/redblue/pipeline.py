"""Red -> Blue -> Analyst over one local folder.

Safety envelope (the caller has already checked that ``target`` is inside an
allowed root):
* only files accepted by the collector are read (ignore lists, symlink
  refusal, size/count/total limits from :class:`ScanLimits`);
* nothing is executed and no network is used, except LLM calls when the
  caller passes an ``LLMClient`` (LLM mode enabled *and* requested);
* code sent to an LLM is secret-masked and capped by ``max_llm_chunks`` and
  ``max_llm_context_chars`` for the whole run;
* nothing is written to the scanned folder: patches are previews. The only
  write is the experience memory inside the user's ARGUS profile.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from argus.agents.client import LLMClient
from argus.collector import collect_files
from argus.deterministic import RulesConfig, run_deterministic
from argus.models import Finding, ScanLimits
from argus.redblue.analyst import Analyst, LlmBudget
from argus.redblue.blue import BlueAgent, PatchDraft
from argus.redblue.context import SourceIndex
from argus.redblue.memory import ExperienceStore
from argus.redblue.red import RedAgent
from argus.redblue.schemas import AgentRunReport
from argus.reporter import verify_no_secrets
from argus.scan_warnings import ScanWarning, build_warnings


@dataclass
class AgentRun:
    report: AgentRunReport
    drafts: list[PatchDraft] = field(default_factory=list)  # server-side only
    root: Path | None = None


async def run_agents(
    target: str | Path,
    limits: ScanLimits,
    rules: RulesConfig,
    *,
    memory: ExperienceStore | None = None,
    llm: LLMClient | None = None,
) -> AgentRun:
    collection = collect_files(target, limits)
    findings = run_deterministic(collection.files, rules, limits)
    stats: dict[str, int] = dict(collection.stats())
    stats["llm_enabled"] = int(llm is not None)

    llm_findings: list[Finding] = []
    budget = LlmBudget(0)
    if llm is not None:
        from argus.agents import LogicAuditor
        from argus.chunker import chunk_chars, chunk_files, context_limit_reached

        chunks = chunk_files(collection.files, limits, rules)
        audit = await LogicAuditor(llm).audit(chunks)
        llm_findings = audit.findings
        used = chunk_chars(chunks)
        budget = LlmBudget(max(limits.max_llm_context_chars - used, 0))
        stats.update({
            "llm_chunks": len(chunks),
            "llm_context_chars": used,
            "llm_chunk_limit_reached": int(len(chunks) >= limits.max_llm_chunks),
            "llm_context_limit_reached": int(context_limit_reached(chunks, limits)),
        })

    index = SourceIndex(collection.files, limits.max_file_bytes, rules)
    red = RedAgent(index).run(findings, llm_findings)
    blue = await BlueAgent(index, llm).run(red.hypotheses)
    analyst = await Analyst(index, memory, llm, budget).run(red.hypotheses, blue.drafts)

    stats.update({
        "hypotheses": len(red.hypotheses),
        "hypotheses_truncated": int(red.truncated),
        "patches": len(blue.drafts),
        "verdict_confirmed": sum(v.verdict.value == "confirmed" for v in analyst.verdicts),
        "verdict_false_positive": sum(v.verdict.value == "false_positive" for v in analyst.verdicts),
        "verdict_needs_review": sum(v.verdict.value == "needs_review" for v in analyst.verdicts),
        "verdict_from_memory": sum(v.from_memory for v in analyst.verdicts),
        "llm_blue_calls": blue.llm_calls,
        "llm_analyst_checks": analyst.llm_checked,
        "llm_errors": blue.llm_errors + analyst.llm_errors,
    })
    if llm is not None:
        stats["llm_calls"] = llm.stats.calls
    warnings = [w for w in build_warnings(stats, limits) if w.level == "warning"]
    if red.truncated:
        warnings.append(ScanWarning(code="hypotheses_truncated", message="Too many hypotheses: only the most severe were analysed.", count=len(red.hypotheses)))
    if analyst.llm_budget_exhausted or blue.llm_skipped:
        warnings.append(ScanWarning(
            code="llm_context_limit",
            message="LLM budget reached: some hypotheses were judged without an LLM check.",
            count=analyst.llm_budget_exhausted + blue.llm_skipped,
            limit=limits.max_llm_context_chars,
        ))

    report = AgentRunReport(
        target_path=Path(target).name,
        hypotheses=red.hypotheses,
        patches=[d.proposal for d in blue.drafts],
        verdicts=analyst.verdicts,
        warnings=warnings,
        stats=stats,
        llm_enabled=llm is not None,
    )
    # Fail closed, exactly like report files: nothing secret-looking leaves.
    verify_no_secrets(json.dumps(report.model_dump(mode="json"), ensure_ascii=False, indent=1), rules)
    return AgentRun(report=report, drafts=blue.drafts, root=collection.root)
