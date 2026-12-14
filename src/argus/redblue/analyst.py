"""Analyst: decides whether a hypothesis is real and whether its patch is acceptable.

Order of evidence (first match wins):
1. the user's own earlier verdict for the same fingerprint (experience memory);
2. test / fixture / mock / example context;
3. with LLM mode: an independent check by the Verifier agent on a masked
   window of code (only for hypotheses that did not come from the
   deterministic scanners, which are exact by construction);
4. the hypothesis' own confidence.

Patch assessment is mechanical and conservative: a patch is only "accept"
for a confirmed finding, when the patched file still parses (Python), when
the change is small, and when it does not come from a language model.
"""

from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import dataclass, field

from argus.agents.client import LLMClient, LLMConfigError, LLMError
from argus.agents.verifier import Verdict, Verifier
from argus.chunker import CodeChunk
from argus.models import Finding, FindingCategory
from argus.redblue.blue import PatchDraft
from argus.redblue.context import SourceIndex, is_test_context, short_id
from argus.redblue.memory import CaseMemory, ExperienceStore
from argus.redblue.schemas import (
    AttackHypothesis,
    AuditVerdict,
    PatchAssessment,
    RiskVector,
    VerdictKind,
)

CONFIRM_THRESHOLD = 0.75
MAX_MINIMAL_LINES = 12
LLM_WINDOW = 20
_CONFIG_VECTORS = frozenset(
    {RiskVector.HARDCODED_SECRET, RiskVector.DEBUG_ENABLED, RiskVector.INSECURE_CONFIG,
     RiskVector.TLS_VERIFICATION_DISABLED}
)


@dataclass
class LlmBudget:
    """Characters of code the Analyst may still send to the LLM in this run."""

    remaining: int

    def take(self, n: int) -> bool:
        if n > self.remaining:
            return False
        self.remaining -= n
        return True


@dataclass
class AnalystResult:
    verdicts: list[AuditVerdict] = field(default_factory=list)
    llm_checked: int = 0
    llm_errors: int = 0
    llm_budget_exhausted: int = 0


def _parses(text: str) -> bool:
    try:
        ast.parse(text)
    except (SyntaxError, ValueError):
        return False
    return True


class Analyst:
    def __init__(
        self,
        index: SourceIndex,
        memory: ExperienceStore | None = None,
        client: LLMClient | None = None,
        budget: LlmBudget | None = None,
    ) -> None:
        self.index = index
        self.memory = memory
        self.client = client
        self.budget = budget or LlmBudget(0)

    # --------------------------------------------------------------- verdicts
    def _chunk(self, h: AttackHypothesis) -> CodeChunk | None:
        src = self.index.get(h.file_path)
        if src is None:
            return None
        lo = max(1, h.line_start - LLM_WINDOW)
        hi = min(len(src.lines), h.line_end + LLM_WINDOW)
        lines = tuple(self.index.mask(src.line(n)) for n in range(lo, hi + 1))
        if not self.budget.take(sum(len(x) + 1 for x in lines)):
            return None
        return CodeChunk(
            chunk_id=short_id("CHK", h.id), file_path=h.file_path,
            language=src.item.language or "text", line_start=lo, line_end=hi, lines=lines,
        )

    async def _llm_verdict(self, h: AttackHypothesis, result: AnalystResult) -> tuple[VerdictKind, str] | None:
        if self.client is None or h.source == "scanner":
            return None
        chunk = self._chunk(h)
        if chunk is None:
            result.llm_budget_exhausted += 1
            return None
        finding = Finding(
            id=h.id, category=FindingCategory.LOGIC, severity=h.severity, title=h.title,
            description=h.description, file_path=h.file_path, line_start=h.line_start, line_end=h.line_end,
        )
        try:
            answer = await Verifier(self.client).verify_one(finding, chunk)
        except LLMConfigError:
            raise
        except LLMError:
            result.llm_errors += 1
            return None
        result.llm_checked += 1
        kind = {
            Verdict.CONFIRMED: VerdictKind.CONFIRMED,
            Verdict.REJECTED: VerdictKind.FALSE_POSITIVE,
            Verdict.UNCERTAIN: VerdictKind.NEEDS_REVIEW,
        }[answer.verdict]
        reason = self.index.mask(answer.reason.strip())[:300]
        return kind, f"LLM check: {reason}" if reason else "LLM check"

    async def _verdict(
        self, h: AttackHypothesis, past: CaseMemory | None, result: AnalystResult
    ) -> tuple[VerdictKind, float, list[str], bool, bool]:
        """(verdict, confidence, reasons, test_context, from_memory)"""
        test_ctx = is_test_context(h.file_path)
        if past is not None and past.user_verdict:
            kind = VerdictKind(past.user_verdict)
            label = "confirmed" if kind is VerdictKind.CONFIRMED else "dismissed as a false positive"
            return kind, 0.95, [f"You {label} this case before (experience memory)."], test_ctx, True
        if test_ctx:
            if h.vector in _CONFIG_VECTORS:
                return (VerdictKind.FALSE_POSITIVE, 0.7,
                        ["Test/fixture/example file: values there are usually synthetic."], True, False)
            return (VerdictKind.NEEDS_REVIEW, min(h.confidence, 0.5),
                    ["Test/fixture/example file: check whether production code shares this pattern."], True, False)
        llm = await self._llm_verdict(h, result)
        if llm is not None:
            kind, reason = llm
            conf = 0.85 if kind is not VerdictKind.NEEDS_REVIEW else 0.5
            return kind, conf, [reason], False, False
        reasons = []
        if past is not None and past.seen_count:
            reasons.append(f"Seen in {past.seen_count} earlier run(s).")
        if h.source == "scanner":
            reasons.insert(0, "Exact match of a deterministic scanner rule.")
        if h.confidence >= CONFIRM_THRESHOLD:
            return VerdictKind.CONFIRMED, h.confidence, reasons or ["Pattern is unambiguous."], False, False
        return (VerdictKind.NEEDS_REVIEW, h.confidence,
                reasons + ["Exploitability depends on where the input comes from."], False, False)

    # ---------------------------------------------------------------- patches
    def _assess(
        self,
        verdict: VerdictKind,
        draft: PatchDraft | None,
        h: AttackHypothesis,
        track: dict[tuple[str, str], dict[str, int]],
    ) -> tuple[PatchAssessment, list[str]]:
        if draft is None:
            return PatchAssessment.NO_PATCH, []
        p = draft.proposal
        src = self.index.get(p.file_path)
        if verdict is VerdictKind.FALSE_POSITIVE:
            return PatchAssessment.REJECT, ["The finding was judged a false positive."]
        if src is not None and src.item.language == "python" and _parses(src.text) and not _parses(draft.patched_text):
            return PatchAssessment.REJECT, ["The patched file is no longer valid Python."]
        reasons: list[str] = []
        outcome = PatchAssessment.ACCEPT
        if p.lines_changed > MAX_MINIMAL_LINES:
            outcome = PatchAssessment.NEEDS_REVIEW
            reasons.append(f"Large change ({p.lines_changed} lines): not minimal.")
        if p.source == "blue-llm":
            outcome = PatchAssessment.NEEDS_REVIEW
            reasons.append("Proposed by a language model.")
        record = track.get((h.vector.value, p.fix_id))
        if record:
            if record["reverted"] > record["applied"] // 2:
                outcome = PatchAssessment.NEEDS_REVIEW
                reasons.append(f"This fix was reverted {record['reverted']} time(s) before.")
            elif record["applied"]:
                reasons.append(f"This fix was applied successfully {record['applied']} time(s) before.")
        if verdict is VerdictKind.NEEDS_REVIEW and outcome is PatchAssessment.ACCEPT:
            outcome = PatchAssessment.NEEDS_REVIEW
            reasons.append("The finding itself still needs review.")
        if outcome is PatchAssessment.ACCEPT:
            reasons.insert(0, "Small, targeted change; the file still parses.")
        if p.risks:
            reasons.append("Check the listed risks before applying.")
        return outcome, reasons

    async def run(self, hypotheses: Sequence[AttackHypothesis], drafts: Sequence[PatchDraft]) -> AnalystResult:
        result = AnalystResult()
        memory = self.memory.lookup([h.fingerprint for h in hypotheses]) if self.memory else {}
        track = self.memory.fix_track_record() if self.memory else {}
        by_hyp = {d.proposal.hypothesis_id: d for d in drafts}
        for h in hypotheses:
            kind, conf, reasons, test_ctx, from_mem = await self._verdict(h, memory.get(h.fingerprint), result)
            draft = by_hyp.get(h.id)
            assessment, patch_reasons = self._assess(kind, draft, h, track)
            result.verdicts.append(
                AuditVerdict(
                    hypothesis_id=h.id, verdict=kind, confidence=round(conf, 2), reasons=reasons,
                    patch_id=draft.proposal.id if draft else None, patch_assessment=assessment,
                    patch_reasons=patch_reasons, test_context=test_ctx, from_memory=from_mem,
                )
            )
        if self.memory is not None and hypotheses:
            verdict_of = {v.hypothesis_id: v.verdict.value for v in result.verdicts}
            self.memory.record_analysis(
                [(h.fingerprint, h.vector.value, h.rule_id, verdict_of[h.id]) for h in hypotheses]
            )
        return result
