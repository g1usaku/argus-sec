"""Stage 3 tests: report assembly/rendering/writing and the `argus` CLI."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from argus.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main
from argus.collector import load_limits
from argus.deterministic.rules import DEFAULT_RULES_PATH, RulesConfig, load_rules
from argus.models import Finding, FindingCategory, ScanReport, Severity
from argus.pipeline import run_scan
from argus import reporter
from argus.reporter import (
    ReportSanitizationError,
    render_json,
    render_markdown,
    sanitize_finding,
    sanitize_text,
    verify_no_secrets,
    write_report,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXED_TIME = datetime(2026, 1, 1, tzinfo=UTC)
# Provider-shaped token assembled at runtime (never stored whole in the repo).
RAW_TOKEN = "gh" + "p_" + "Q7rZk2Lm9PvT4wN8bY3cF6hJ1sD5gR0aKq7M"


@pytest.fixture(scope="module")
def rules() -> RulesConfig:
    return load_rules(DEFAULT_RULES_PATH)


@pytest.fixture
def vulnerable_report(vulnerable_app: Path, rules: RulesConfig) -> ScanReport:
    return run_scan(vulnerable_app, load_limits(), rules, generated_at=FIXED_TIME)


@pytest.fixture
def clean_report(clean_app: Path, rules: RulesConfig) -> ScanReport:
    return run_scan(clean_app, load_limits(), rules, generated_at=FIXED_TIME)


def run_cli(*args: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(list(args), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def assert_clean(text: str, raw_values: tuple[str, ...] | list[str]) -> None:
    for raw in raw_values:
        assert raw not in text, "raw secret leaked into a report"


# --------------------------------------------------------------------------- #
# build_report / stats
# --------------------------------------------------------------------------- #
def test_report_stats_vulnerable(vulnerable_report: ScanReport) -> None:
    s = vulnerable_report.stats
    assert s["findings_total"] == 14
    assert (s["findings_secret"], s["findings_config"], s["findings_logic"]) == (4, 10, 0)
    assert (s["findings_high"], s["findings_medium"], s["findings_critical"]) == (8, 6, 0)
    assert (s["findings_verified"], s["findings_unverified"]) == (0, 14)
    assert s["collected_files"] == len(vulnerable_report.collected_files) == 6
    assert s["skipped_files"] == len(vulnerable_report.skipped_files) == 3  # dir, binary, oversized
    assert vulnerable_report.tool_version
    assert vulnerable_report.generated_at == FIXED_TIME


def test_findings_sorted_by_severity_then_location(vulnerable_report: ScanReport) -> None:
    keys = [(-f.severity.rank, f.file_path, f.line_start) for f in vulnerable_report.findings]
    assert keys == sorted(keys)
    assert vulnerable_report.findings[0].severity is Severity.HIGH


def test_report_stats_clean(clean_report: ScanReport) -> None:
    assert clean_report.findings == []
    assert clean_report.stats["findings_total"] == 0
    assert clean_report.stats["collected_files"] == 5


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #
def test_render_json(vulnerable_report: ScanReport, rules: RulesConfig, vulnerable_raw_secrets) -> None:
    text = render_json(vulnerable_report, rules)
    data = json.loads(text)
    assert data["target_path"] == vulnerable_report.target_path
    assert len(data["findings"]) == 14
    assert data["stats"]["findings_total"] == 14
    assert all("path" not in item for item in data["collected_files"])
    secret = next(f for f in data["findings"] if f["category"] == "secret")
    assert secret["masked_secret"] and "***" in secret["masked_secret"]
    assert {"line_start", "line_end", "snippet", "recommendation", "verified"} <= set(secret)
    assert_clean(text, vulnerable_raw_secrets)
    # Same input + same timestamp -> byte-identical report.
    assert render_json(vulnerable_report, rules) == text


def test_render_markdown(vulnerable_report: ScanReport, rules: RulesConfig, vulnerable_raw_secrets) -> None:
    text = render_markdown(vulnerable_report, rules)
    assert text.startswith("# ARGUS security report")
    assert "## Summary" in text and "## Findings (14)" in text
    assert "| high | 8 |" in text
    assert "`deploy/prod.env` L5" in text
    assert "**Masked secret:** `oc***FR`" in text
    assert "**Recommendation:**" in text
    assert "## Skipped files (3)" in text and "binary_file" in text
    assert_clean(text, vulnerable_raw_secrets)


def test_render_clean_reports(clean_report: ScanReport, rules: RulesConfig) -> None:
    md = render_markdown(clean_report, rules)
    assert "No findings." in md
    assert json.loads(render_json(clean_report, rules))["findings"] == []


def _finding(**overrides: object) -> Finding:
    base = dict(
        id="SEC-1",
        category=FindingCategory.SECRET,
        severity=Severity.HIGH,
        title="Token",
        description="desc",
        file_path="a.py",
        line_start=1,
        line_end=1,
        snippet="x",
    )
    base.update(overrides)
    return Finding(**base)


def test_sanitize_text_and_finding(rules: RulesConfig) -> None:
    assert RAW_TOKEN not in sanitize_text(f"token: {RAW_TOKEN}\nnext line", rules)
    leaky = _finding(description=f"found {RAW_TOKEN}", snippet=f'GH = "{RAW_TOKEN}"')
    cleaned = sanitize_finding(leaky, rules)
    assert RAW_TOKEN not in cleaned.model_dump_json()


def test_sanitize_long_lines_in_windows(rules: RulesConfig) -> None:
    long_line = "a " * 2000 + RAW_TOKEN + " b" * 10
    assert len(long_line) > rules.scan.max_line_chars
    assert RAW_TOKEN not in sanitize_text(long_line, rules)
    with pytest.raises(ReportSanitizationError):
        verify_no_secrets(long_line, rules)


def test_render_fails_closed_if_a_secret_survives(
    vulnerable_report: ScanReport, rules: RulesConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Simulate a bug upstream: a finding carrying a raw secret, sanitiser disabled.
    monkeypatch.setattr(reporter, "sanitize_finding", lambda f, r: f)
    leaky = vulnerable_report.model_copy(
        update={"findings": [_finding(snippet=f'GH = "{RAW_TOKEN}"')]}
    )
    with pytest.raises(ReportSanitizationError):
        render_markdown(leaky, rules)
    with pytest.raises(ReportSanitizationError):
        render_json(leaky, rules)


def test_markdown_escapes_repository_controlled_text(rules: RulesConfig) -> None:
    finding = _finding(
        category=FindingCategory.CONFIG,
        title="<img src=x onerror=alert(1)>",
        description="# not a heading | [link](http://evil)",
        file_path="weird`name<b>.yaml",
    )
    report = ScanReport(target_path="t", findings=[finding], stats={"findings_total": 1})
    md = render_markdown(report, rules)
    assert "<img" not in md
    assert "&lt;img" in md
    assert "\\[link\\]" in md
    assert "``weird`name<b>.yaml``" in md  # inside a code span: inert


# --------------------------------------------------------------------------- #
# Writing
# --------------------------------------------------------------------------- #
def test_write_report_creates_parents_and_is_private(tmp_path: Path) -> None:
    target = tmp_path / "a" / "b" / "r.argus.md"
    write_report("hello\n", target)
    assert target.read_text(encoding="utf-8") == "hello\n"
    assert [p.name for p in target.parent.iterdir()] == ["r.argus.md"]  # no temp left
    if os.name == "posix":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_write_report_overwrites_file(tmp_path: Path) -> None:
    target = tmp_path / "r.json"
    write_report("1", target)
    write_report("2", target)
    assert target.read_text(encoding="utf-8") == "2"


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
def test_write_report_refuses_symlink(tmp_path: Path) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    link = tmp_path / "r.argus.md"
    try:
        link.symlink_to(victim)
    except OSError:
        pytest.skip("cannot create symlinks")
    with pytest.raises(FileExistsError):
        write_report("overwrite", link)
    assert victim.read_text(encoding="utf-8") == "keep"


# --------------------------------------------------------------------------- #
# CLI via main()
# --------------------------------------------------------------------------- #
def test_cli_vulnerable_default_fails_on_high(
    vulnerable_app: Path, tmp_path: Path, vulnerable_raw_secrets
) -> None:
    out_dir = tmp_path / "out"
    code, out, err = run_cli("scan", str(vulnerable_app), "--output-dir", str(out_dir))
    assert code == EXIT_FINDINGS
    json_file = out_dir / "vulnerable_app.argus.json"
    md_file = out_dir / "vulnerable_app.argus.md"
    assert json_file.is_file() and md_file.is_file()
    assert "14 findings" in out and str(json_file) in out
    assert "at or above 'high'" in err
    for text in (json_file.read_text("utf-8"), md_file.read_text("utf-8"), out, err):
        assert_clean(text, vulnerable_raw_secrets)


@pytest.mark.parametrize(
    ("fail_on", "expected"),
    [("none", EXIT_OK), ("critical", EXIT_OK), ("high", EXIT_FINDINGS), ("info", EXIT_FINDINGS)],
)
def test_cli_fail_on_threshold(vulnerable_app: Path, tmp_path: Path, fail_on: str, expected: int) -> None:
    code, _, _ = run_cli("scan", str(vulnerable_app), "--output-dir", str(tmp_path), "--fail-on", fail_on, "-q")
    assert code == expected


def test_cli_clean_app_exits_zero(clean_app: Path, tmp_path: Path) -> None:
    code, out, _ = run_cli("scan", str(clean_app), "--output-dir", str(tmp_path), "--fail-on", "info")
    assert code == EXIT_OK
    assert "0 findings" in out


def test_cli_format_and_explicit_paths(vulnerable_app: Path, tmp_path: Path) -> None:
    json_out = tmp_path / "custom" / "scan.json"
    code, _, _ = run_cli(
        "scan", str(vulnerable_app), "--format", "json", "--json-out", str(json_out),
        "--output-dir", str(tmp_path / "unused"), "--fail-on", "none",
    )
    assert code == EXIT_OK
    assert json.loads(json_out.read_text("utf-8"))["stats"]["findings_total"] == 14
    assert not (tmp_path / "unused").exists()

    md_out = tmp_path / "only.md"
    code, _, _ = run_cli("scan", str(vulnerable_app), "--format", "markdown", "--md-out", str(md_out), "--fail-on", "none")
    assert code == EXIT_OK and md_out.is_file()


def test_cli_quiet(clean_app: Path, tmp_path: Path) -> None:
    code, out, err = run_cli("scan", str(clean_app), "--output-dir", str(tmp_path), "-q")
    assert (code, out, err) == (EXIT_OK, "", "")


@pytest.mark.parametrize(
    "args",
    [
        [],  # no subcommand
        ["scan"],  # missing path
        ["scan", ".", "--format", "xml"],
        ["scan", ".", "--fail-on", "urgent"],
        ["scan", ".", "--format", "json", "--md-out", "x.md"],
        ["scan", ".", "--format", "markdown", "--json-out", "x.json"],
    ],
)
def test_cli_usage_errors(args: list[str]) -> None:
    code, _, err = run_cli(*args)
    assert code == EXIT_USAGE
    assert "error" in err


def test_cli_missing_path(tmp_path: Path) -> None:
    code, _, err = run_cli("scan", str(tmp_path / "nope"), "--output-dir", str(tmp_path))
    assert code == EXIT_USAGE and "not a directory" in err


def test_cli_bad_rules_and_limits(clean_app: Path, tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("nope: [\n", encoding="utf-8")
    for flag in ("--rules", "--limits"):
        code, _, err = run_cli("scan", str(clean_app), flag, str(bad), "--output-dir", str(tmp_path))
        assert code == EXIT_USAGE and "config error" in err


def test_cli_write_failure(clean_app: Path, tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    code, _, err = run_cli("scan", str(clean_app), "--output-dir", str(blocker / "sub"))
    assert code == EXIT_ERROR and "scan failed" in err


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == EXIT_OK
    assert "argus" in capsys.readouterr().out


# --------------------------------------------------------------------------- #
# CLI as a real process
# --------------------------------------------------------------------------- #
def test_cli_subprocess(vulnerable_app: Path, tmp_path: Path, vulnerable_raw_secrets) -> None:
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
    proc = subprocess.run(
        [sys.executable, "-m", "argus", "scan", str(vulnerable_app), "--output-dir", str(tmp_path)],
        capture_output=True, text=True, env=env, cwd=tmp_path, timeout=60, check=False,
    )
    assert proc.returncode == EXIT_FINDINGS, proc.stderr
    report = tmp_path / "vulnerable_app.argus.md"
    assert report.is_file()
    assert_clean(report.read_text("utf-8") + proc.stdout + proc.stderr, vulnerable_raw_secrets)
