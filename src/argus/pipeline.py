"""End-to-end deterministic scan: collect -> secrets + configs -> ScanReport.

Kept separate from the CLI so the HTTP API (later stage) reuses the same path.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from argus.collector import collect_files
from argus.deterministic import RulesConfig, run_deterministic
from argus.models import ScanLimits, ScanReport
from argus.reporter import build_report


def run_scan(
    target: str | Path,
    limits: ScanLimits,
    rules: RulesConfig,
    *,
    generated_at: datetime | None = None,
) -> ScanReport:
    collection = collect_files(target, limits)
    findings = run_deterministic(collection.files, rules, limits)
    return build_report(
        target=str(target),
        collection=collection,
        findings=findings,
        rules=rules,
        generated_at=generated_at,
    )
