"""ARGUS command-line interface.

    argus scan PATH [--format both] [--output-dir reports] [--fail-on high] [--llm]

The deterministic scan is the default and makes no network calls; --llm adds
the Logic Auditor and Verifier agents (needs the [llm] extra and credentials).

Exit codes (stable, documented for CI use):
    0  scan finished, no finding at or above --fail-on
    1  scan finished, at least one finding at or above --fail-on
    2  usage or configuration error (flags, path, limits.yaml, rules.yaml, LLM setup)
    3  scan or report-writing failure (I/O error, sanitisation failure)
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TextIO

from argus import __version__
from argus.agents.client import LLMClient, LLMConfigError
from argus.collector import LimitsConfigError, load_limits
from argus.deterministic.rules import RulesConfigError, load_rules
from argus.models import ScanLimits, ScanReport, Severity
from argus.pipeline import run_scan
from argus.reporter import (
    REPORT_SUFFIX_JSON,
    REPORT_SUFFIX_MD,
    ReportSanitizationError,
    default_report_name,
    max_severity,
    render_json,
    render_markdown,
    write_report,
)

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_ERROR = 3

FAIL_ON_CHOICES = [s.value for s in Severity] + ["none"]


class _ArgumentParser(argparse.ArgumentParser):
    """argparse that raises instead of calling sys.exit, so main() owns exit codes."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise _UsageError(f"{self.prog}: error: {message}")


class _UsageError(Exception):
    pass


def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="argus",
        description="ARGUS: deterministic security scanner for code, secrets and configs.",
    )
    parser.add_argument("--version", action="version", version=f"argus {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, parser_class=_ArgumentParser)

    scan = sub.add_parser("scan", help="scan a directory and write reports")
    scan.add_argument("path", type=Path, help="directory to scan")
    scan.add_argument(
        "--format",
        choices=["markdown", "json", "both"],
        default="both",
        help="report format(s) to write (default: both)",
    )
    scan.add_argument(
        "--output-dir",
        type=Path,
        default=Path("reports"),
        help="directory for reports named <target>.argus.{json,md} (default: reports/)",
    )
    scan.add_argument("--json-out", type=Path, help="explicit path for the JSON report")
    scan.add_argument("--md-out", type=Path, help="explicit path for the Markdown report")
    scan.add_argument("--limits", type=Path, help="limits.yaml (default: $ARGUS_LIMITS_PATH or config/limits.yaml)")
    scan.add_argument("--rules", type=Path, help="rules.yaml (default: $ARGUS_RULES_PATH or config/rules.yaml)")
    scan.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="high",
        help="exit 1 if a finding of this severity or higher exists (default: high; 'none' never fails)",
    )
    scan.add_argument(
        "--llm",
        action="store_true",
        help="also run the LLM Logic Auditor and Verifier agents (off by default: costs tokens, "
        "sends secret-masked code to the model provider)",
    )
    scan.add_argument("-q", "--quiet", action="store_true", help="print nothing on success")
    return parser


def _report_paths(args: argparse.Namespace) -> tuple[Path | None, Path | None]:
    want_json = args.format in ("json", "both")
    want_md = args.format in ("markdown", "both")
    if args.json_out and not want_json:
        raise _UsageError("argus scan: error: --json-out requires --format json or both")
    if args.md_out and not want_md:
        raise _UsageError("argus scan: error: --md-out requires --format markdown or both")
    base = args.output_dir / default_report_name(args.path)
    json_path = (args.json_out or base.with_name(base.name + REPORT_SUFFIX_JSON)) if want_json else None
    md_path = (args.md_out or base.with_name(base.name + REPORT_SUFFIX_MD)) if want_md else None
    return json_path, md_path


def should_fail(report: ScanReport, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    worst = max_severity(report)
    return worst is not None and worst.rank >= Severity(fail_on).rank


def _print_summary(report: ScanReport, written: list[Path], out: TextIO) -> None:
    s = report.stats
    by_severity = ", ".join(f"{sev.value}={s.get(f'findings_{sev.value}', 0)}" for sev in Severity)
    if s.get("llm_enabled"):
        print(
            f"LLM agents: {s.get('llm_chunks_audited', 0)}/{s.get('llm_chunks', 0)} chunks audited, "
            f"{s.get('llm_confirmed', 0)} confirmed, {s.get('llm_rejected', 0)} rejected, "
            f"{s.get('llm_errors', 0)} errors",
            file=out,
        )
    print(
        f"ARGUS scanned {s.get('collected_files', 0)} files "
        f"({s.get('skipped_files', 0)} skipped): "
        f"{s.get('findings_total', 0)} findings [{by_severity}]",
        file=out,
    )
    for path in written:
        print(f"  report: {path}", file=out)


def build_llm_client(limits: ScanLimits, api_key: str | None = None) -> LLMClient:
    """Default production client: Claude provider + ARGUS safety envelope.

    ``api_key`` is only passed by ``argus-api`` when the user saved a key in the
    web panel; otherwise the SDK reads credentials from the environment."""
    from argus.agents.anthropic_provider import AnthropicProvider

    try:
        timeout = float(os.environ.get("ARGUS_LLM_TIMEOUT", "120"))
    except ValueError as exc:
        raise LLMConfigError("ARGUS_LLM_TIMEOUT must be a number of seconds") from exc
    return LLMClient(
        AnthropicProvider.from_env(api_key),
        max_concurrency=limits.max_concurrent_llm_requests,
        timeout_s=timeout,
    )


def _cmd_scan(
    args: argparse.Namespace,
    out: TextIO,
    err: TextIO,
    llm_factory: Callable[[ScanLimits], LLMClient],
) -> int:
    json_path, md_path = _report_paths(args)
    if not args.path.is_dir():
        print(f"argus: error: not a directory: {args.path}", file=err)
        return EXIT_USAGE

    try:
        limits = load_limits(args.limits)
        rules = load_rules(args.rules)
    except (LimitsConfigError, RulesConfigError) as exc:
        print(f"argus: config error: {exc}", file=err)
        return EXIT_USAGE

    llm: LLMClient | None = None
    if args.llm:
        try:
            llm = llm_factory(limits)
        except LLMConfigError as exc:
            print(f"argus: LLM config error: {exc}", file=err)
            return EXIT_USAGE

    try:
        report = run_scan(args.path, limits, rules, llm=llm)
        rendered: list[tuple[Path, str]] = []
        if json_path:
            rendered.append((json_path, render_json(report, rules)))
        if md_path:
            rendered.append((md_path, render_markdown(report, rules)))
        # Render everything first: a sanitisation failure writes nothing.
        written = [write_report(text, path) for path, text in rendered]
    except ReportSanitizationError as exc:
        print(f"argus: refusing to write report: {exc}", file=err)
        return EXIT_ERROR
    except LLMConfigError as exc:
        print(f"argus: LLM config error: {exc}", file=err)
        return EXIT_USAGE
    except OSError as exc:
        print(f"argus: scan failed: {exc}", file=err)
        return EXIT_ERROR

    if not args.quiet:
        _print_summary(report, written, out)
        if report.stats.get("llm_errors"):
            print(
                f"argus: warning: {report.stats['llm_errors']} LLM call(s) failed; "
                "see llm_* stats in the report",
                file=err,
            )
    if should_fail(report, args.fail_on):
        if not args.quiet:
            print(f"argus: findings at or above '{args.fail_on}' found", file=err)
        return EXIT_FINDINGS
    return EXIT_OK


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    llm_factory: Callable[[ScanLimits], LLMClient] | None = None,
) -> int:
    """CLI entry point. ``llm_factory`` lets tests inject an offline LLM client."""
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        if args.command == "scan":
            return _cmd_scan(args, out, err, llm_factory or build_llm_client)
    except _UsageError as exc:
        print(str(exc), file=err)
        return EXIT_USAGE
    except SystemExit as exc:  # --help / --version
        return int(exc.code or 0)
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
