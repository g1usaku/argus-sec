"""LLM agent loop: chunk -> Logic Auditor -> Verifier.

Only used when LLM mode is explicitly enabled (``argus scan --llm`` or
``run_scan(..., llm=client)``); the deterministic scan never imports a provider.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from argus.agents.auditor import LogicAuditor
from argus.agents.client import (
    LLMClient,
    LLMConfigError,
    LLMError,
    LLMProvider,
    LLMRefusalError,
    LLMRequest,
    LLMResponseError,
    LLMTimeoutError,
    LLMTransientError,
)
from argus.agents.verifier import Verifier
from argus.chunker import chunk_chars, chunk_files, context_limit_reached
from argus.deterministic.rules import RulesConfig
from argus.models import FileItem, Finding, ScanLimits

__all__ = [
    "AgentRunResult",
    "LLMClient",
    "LLMConfigError",
    "LLMError",
    "LLMProvider",
    "LLMRefusalError",
    "LLMRequest",
    "LLMResponseError",
    "LLMTimeoutError",
    "LLMTransientError",
    "LogicAuditor",
    "Verifier",
    "run_llm_agents",
]


@dataclass
class AgentRunResult:
    findings: list[Finding] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


async def run_llm_agents(
    files: Sequence[FileItem],
    limits: ScanLimits,
    rules: RulesConfig,
    client: LLMClient,
) -> AgentRunResult:
    chunks = chunk_files(files, limits, rules)
    audit = await LogicAuditor(client).audit(chunks)
    verification = await Verifier(client).verify(audit.findings, chunks)
    stats = {
        "llm_chunks": len(chunks),
        "llm_chunk_limit_reached": int(len(chunks) >= limits.max_llm_chunks),
        "llm_context_chars": chunk_chars(chunks),
        "llm_context_limit_reached": int(context_limit_reached(chunks, limits)),
        "llm_chunks_audited": audit.chunks_audited,
        "llm_candidates": len(audit.findings),
        "llm_candidates_dropped": audit.dropped_candidates,
        "llm_confirmed": verification.confirmed,
        "llm_rejected": verification.rejected,
        "llm_uncertain": verification.uncertain,
        "llm_errors": len(audit.errors) + len(verification.errors),
        "llm_calls": client.stats.calls,
        "llm_retries": client.stats.retries,
    }
    return AgentRunResult(
        findings=verification.findings,
        stats=stats,
        errors=audit.errors + verification.errors,
    )
