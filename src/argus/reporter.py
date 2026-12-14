"""Report Generator: ScanReport assembly, JSON/Markdown rendering, safe writing.

Secrets are masked twice before anything is written:
1. every text field of every Finding is re-sanitised with the secret rules
   (unfiltered, i.e. over-cautious);
2. the fully rendered JSON/Markdown is verified line by line; if any
   secret-looking value survived, rendering fails with ReportSanitizationError
   and nothing is written (fail closed).
"""

from __future__ import annotations

import html
import json
import os
import re
import tempfile
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from argus import __version__
from argus.collector import CollectionResult
from argus.deterministic.rules import RulesConfig
from argus.deterministic.secrets import find_secrets_in_line, mask_secret
from argus.models import (
    Finding,
    FindingCategory,
    ScanReport,
    Severity,
    SkippedFile,
    SkipReason,
)

_WINDOW_OVERLAP = 256  # > longest secret a rule can match (200 chars)
_SANITISED_FIELDS = ("title", "description", "snippet", "masked_secret", "recommendation")
MAX_SKIPPED_LISTED = 50
REPORT_SUFFIX_JSON = ".argus.json"
REPORT_SUFFIX_MD = ".argus.md"


class ReportSanitizationError(RuntimeError):
    """A rendered report still contains a secret-looking value."""


# --------------------------------------------------------------------------- #
# Sanitisation
# --------------------------------------------------------------------------- #
def _secret_spans(line: str, rules: RulesConfig, *, filtered: bool) -> list[tuple[int, int, str]]:
    """Secret spans in a line of any length (long lines are scanned in
    overlapping windows so that nothing escapes the line-length guard)."""
    limit = rules.scan.max_line_chars
    step = max(limit - _WINDOW_OVERLAP, 1)
    starts = [0] if len(line) <= limit else range(0, len(line), step)
    spans: list[tuple[int, int, str]] = []
    for offset in starts:
        window = line[offset : offset + limit]
        for m in find_secrets_in_line(window, rules, filtered=filtered):
            start, end = offset + m.start, offset + m.end
            if not any(start < e and s < end for s, e, _ in spans):
                spans.append((start, end, m.value))
    return sorted(spans)


def sanitize_text(text: str, rules: RulesConfig) -> str:
    """Mask every secret-looking value in ``text`` (multi-line safe)."""
    out_lines = []
    for line in text.split("\n"):
        for start, end, value in reversed(_secret_spans(line, rules, filtered=False)):
            line = line[:start] + mask_secret(value) + line[end:]
        out_lines.append(line)
    return "\n".join(out_lines)


def sanitize_finding(finding: Finding, rules: RulesConfig) -> Finding:
    updates = {}
    for name in _SANITISED_FIELDS:
        value = getattr(finding, name)
        if value:
            cleaned = sanitize_text(value, rules)
            if cleaned != value:
                updates[name] = cleaned
    return finding.model_copy(update=updates) if updates else finding


def verify_no_secrets(text: str, rules: RulesConfig) -> None:
    """Raise if ``text`` contains a value the secret scanner would report."""
    for number, line in enumerate(text.split("\n"), start=1):
        if _secret_spans(line, rules, filtered=True):
            raise ReportSanitizationError(
                f"rendered report line {number} still contains a secret-like value"
            )


# --------------------------------------------------------------------------- #
# Report assembly
# --------------------------------------------------------------------------- #
def _sort_key(f: Finding) -> tuple[int, str, int, str]:
    return (-f.severity.rank, f.file_path, f.line_start, f.id)


def compute_stats(collection: CollectionResult, findings: list[Finding]) -> dict[str, int]:
    stats = dict(collection.stats())
    stats["findings_total"] = len(findings)
    for category in FindingCategory:
        stats[f"findings_{category.value}"] = sum(1 for f in findings if f.category is category)
    for severity in Severity:
        stats[f"findings_{severity.value}"] = sum(1 for f in findings if f.severity is severity)
    stats["findings_verified"] = sum(1 for f in findings if f.verified)
    stats["findings_unverified"] = stats["findings_total"] - stats["findings_verified"]
    return stats


def build_report(
    target: str,
    collection: CollectionResult,
    findings: Iterable[Finding],
    rules: RulesConfig,
    generated_at: datetime | None = None,
    extra_stats: dict[str, int] | None = None,
) -> ScanReport:
    clean = sorted((sanitize_finding(f, rules) for f in findings), key=_sort_key)
    stats = compute_stats(collection, clean)
    stats.update(extra_stats or {})
    return ScanReport(
        target_path=target,
        collected_files=list(collection.files),
        skipped_files=list(collection.skipped),
        findings=clean,
        stats=stats,
        generated_at=generated_at or datetime.now(UTC),
        tool_version=__version__,
    )


def max_severity(report: ScanReport) -> Severity | None:
    return max((f.severity for f in report.findings), key=lambda s: s.rank, default=None)


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #
def render_json(report: ScanReport, rules: RulesConfig) -> str:
    # Absolute paths of collected files are omitted: they leak the local
    # directory layout and add nothing that relative_path does not give.
    data = report.model_dump(
        mode="json", exclude={"collected_files": {"__all__": {"path"}}}
    )
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    verify_no_secrets(text, rules)
    return text


def _md(text: str) -> str:
    """Escape repository-controlled text for Markdown (and inline HTML)."""
    text = html.escape(" ".join(str(text).split()), quote=False)
    text = re.sub(r"([\\`*_\[\]|])", r"\\\1", text)
    return "\\" + text if text.startswith(("#", "-", "+", ">")) else text


def _code(text: str) -> str:
    """Inline code span that survives backticks inside ``text``."""
    text = " ".join(str(text).split())
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _code_block(text: str) -> str:
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text}\n{fence}"


def _location(f: Finding) -> str:
    lines = f"L{f.line_start}" if f.line_start == f.line_end else f"L{f.line_start}-L{f.line_end}"
    return f"{_code(f.file_path)} {lines}"


def _mode(stats: dict[str, int]) -> str:
    if stats.get("llm_enabled"):
        return (
            "deterministic + LLM agents (Logic Auditor -> Verifier; "
            "logic findings are reported only when confirmed or when verification failed)"
        )
    return "deterministic only (no LLM calls)"


def render_markdown(report: ScanReport, rules: RulesConfig) -> str:
    s = report.stats
    out: list[str] = ["# ARGUS security report", ""]
    out += [
        f"- **Target:** {_code(report.target_path)}",
        f"- **Generated:** {report.generated_at.isoformat() if report.generated_at else 'n/a'}",
        f"- **ARGUS version:** {report.tool_version or 'n/a'}",
        f"- **Mode:** {_mode(s)}",
        "",
        "## Summary",
        "",
        "| Severity | Findings |",
        "|---|---:|",
    ]
    out += [f"| {sev.value} | {s.get(f'findings_{sev.value}', 0)} |" for sev in Severity]
    out += [
        f"| **total** | **{s.get('findings_total', 0)}** |",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Secrets | {s.get('findings_secret', 0)} |",
        f"| Config issues | {s.get('findings_config', 0)} |",
        f"| Logic issues | {s.get('findings_logic', 0)} |",
        f"| Verified / unverified | {s.get('findings_verified', 0)} / {s.get('findings_unverified', 0)} |",
        f"| Files collected | {s.get('collected_files', 0)} |",
        f"| Files skipped | {s.get('skipped_files', 0)} |",
    ]
    if s.get("llm_enabled"):
        out += [
            f"| LLM chunks audited | {s.get('llm_chunks_audited', 0)} / {s.get('llm_chunks', 0)} |",
            f"| LLM candidates (confirmed / rejected / uncertain) | {s.get('llm_candidates', 0)} "
            f"({s.get('llm_confirmed', 0)} / {s.get('llm_rejected', 0)} / {s.get('llm_uncertain', 0)}) |",
            f"| LLM errors | {s.get('llm_errors', 0)} |",
        ]
    out += [
        "",
        f"## Findings ({len(report.findings)})",
        "",
    ]
    if not report.findings:
        out += ["No findings.", ""]
    for index, f in enumerate(report.findings, start=1):
        out += [
            f"### {index}. [{f.severity.value.upper()}] {_md(f.title)}",
            "",
            f"- **Location:** {_location(f)}",
            f"- **Category:** {f.category.value} · **Rule:** {_code(f.rule_id or 'n/a')}"
            f" · **Verified:** {'yes' if f.verified else 'no'} · **ID:** {_code(f.id)}",
        ]
        if f.masked_secret:
            out.append(f"- **Masked secret:** {_code(f.masked_secret)}")
        out += ["", _md(f.description), ""]
        if f.snippet:
            out += [_code_block(f.snippet), ""]
        if f.recommendation:
            out += [f"**Recommendation:** {_md(f.recommendation)}", ""]

    out += _render_skipped(report.skipped_files)
    text = "\n".join(out).rstrip() + "\n"
    verify_no_secrets(text, rules)
    return text


def _render_skipped(skipped: list[SkippedFile]) -> list[str]:
    out = [f"## Skipped files ({len(skipped)})", ""]
    if not skipped:
        return out + ["Nothing was skipped.", ""]
    out += ["| Reason | Count |", "|---|---:|"]
    for reason in SkipReason:
        count = sum(1 for item in skipped if item.reason is reason)
        if count:
            out.append(f"| {reason.value} | {count} |")
    out += ["", "<details><summary>Skipped paths</summary>", ""]
    for item in skipped[:MAX_SKIPPED_LISTED]:
        detail = f" ({_md(item.detail)})" if item.detail else ""
        out.append(f"- {_code(item.relative_path)}: {item.reason.value}{detail}")
    if len(skipped) > MAX_SKIPPED_LISTED:
        out.append(f"- ... and {len(skipped) - MAX_SKIPPED_LISTED} more")
    out += ["", "</details>", ""]
    return out


# --------------------------------------------------------------------------- #
# Writing
# --------------------------------------------------------------------------- #
def default_report_name(target: str | Path) -> str:
    """``reports/<name>.argus.json`` style base name, matching .gitignore."""
    name = Path(target).resolve().name or "scan"
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)


def write_report(text: str, destination: str | Path) -> Path:
    """Atomically write ``text`` to ``destination`` (mode 0600).

    Parent directories are created. An existing symlink at the destination is
    refused instead of followed, so a malicious link cannot redirect the write.
    """
    path = Path(destination)
    if path.is_symlink():
        raise FileExistsError(f"refusing to overwrite symlink: {path}")
    if path.exists() and not path.is_file():
        raise IsADirectoryError(f"report destination is not a file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".argus-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(tmp_name, path)  # replaces, never follows, a symlink racing in
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    return path
