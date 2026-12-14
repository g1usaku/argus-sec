"""End-to-end scan: collect -> secrets + configs [-> LLM agents] -> ScanReport.

Kept separate from the CLI so the HTTP API (later stage) reuses the same path.
The LLM stage runs only when an ``LLMClient`` is passed explicitly; without
one the scan is fully deterministic and makes no network calls.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from pathlib import Path

from argus.collector import collect_files
from argus.deterministic import RulesConfig, run_deterministic
from argus.models import ScanLimits, ScanReport
from argus.reporter import build_report

# client.py is provider-agnostic: importing it never loads an LLM SDK.
from argus.agents.client import LLMClient


async def run_scan_async(
    target: str | Path,
    limits: ScanLimits,
    rules: RulesConfig,
    *,
    generated_at: datetime | None = None,
    llm: LLMClient | None = None,
) -> ScanReport:
    collection = collect_files(target, limits)
    findings = run_deterministic(collection.files, rules, limits)
    extra_stats: dict[str, int] = {"llm_enabled": int(llm is not None)}
    if llm is not None:
        from argus.agents import run_llm_agents

        agents = await run_llm_agents(collection.files, limits, rules, llm)
        findings = findings + agents.findings
        extra_stats.update(agents.stats)
    return build_report(
        target=str(target),
        collection=collection,
        findings=findings,
        rules=rules,
        generated_at=generated_at,
        extra_stats=extra_stats,
    )


def run_scan(
    target: str | Path,
    limits: ScanLimits,
    rules: RulesConfig,
    *,
    generated_at: datetime | None = None,
    llm: LLMClient | None = None,
) -> ScanReport:
    """Synchronous wrapper (CLI). Inside a running event loop use run_scan_async."""
    return asyncio.run(
        run_scan_async(target, limits, rules, generated_at=generated_at, llm=llm)
    )
