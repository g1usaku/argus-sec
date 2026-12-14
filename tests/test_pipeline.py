"""End-to-end pipeline tests: collector -> deterministic scanners [-> agents] -> report."""

from __future__ import annotations

import asyncio
import json
import socket
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fakes import FakeProvider, make_client, oracle

from argus.collector import load_limits
from argus.deterministic.rules import DEFAULT_RULES_PATH, RulesConfig, load_rules
from argus.models import FindingCategory, ScanLimits, Severity
from argus.pipeline import run_scan, run_scan_async
from argus.reporter import render_json, render_markdown

FIXED = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture(scope="module")
def rules() -> RulesConfig:
    return load_rules(DEFAULT_RULES_PATH)


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Any outbound connection or DNS lookup fails the test: proves the scan stays offline.

    (Creating sockets is still allowed: asyncio uses a local socketpair internally.)
    """

    def refuse(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def test_deterministic_vulnerable_app(vulnerable_app: Path, rules: RulesConfig, no_network, vulnerable_raw_secrets) -> None:
    report = run_scan(vulnerable_app, load_limits(), rules, generated_at=FIXED)
    s = report.stats
    assert s["llm_enabled"] == 0
    assert (s["collected_files"], s["skipped_files"]) == (6, 3)
    assert (s["findings_total"], s["findings_secret"], s["findings_config"], s["findings_logic"]) == (14, 4, 10, 0)
    assert {f.category for f in report.findings} == {FindingCategory.SECRET, FindingCategory.CONFIG}
    assert all(not f.verified for f in report.findings)
    for text in (render_json(report, rules), render_markdown(report, rules)):
        for raw in vulnerable_raw_secrets:
            assert raw not in text


def test_deterministic_clean_app(clean_app: Path, rules: RulesConfig, no_network) -> None:
    report = run_scan(clean_app, load_limits(), rules, generated_at=FIXED)
    assert report.findings == []
    assert report.stats["collected_files"] == 5 and report.stats["findings_total"] == 0


def test_deterministic_scan_is_reproducible(vulnerable_app: Path, rules: RulesConfig) -> None:
    first = render_json(run_scan(vulnerable_app, load_limits(), rules, generated_at=FIXED), rules)
    second = render_json(run_scan(vulnerable_app, load_limits(), rules, generated_at=FIXED), rules)
    assert first == second


def test_agent_mode_vulnerable_app(vulnerable_app: Path, rules: RulesConfig, no_network, vulnerable_raw_secrets) -> None:
    provider = FakeProvider(oracle)
    report = run_scan(vulnerable_app, load_limits(), rules, generated_at=FIXED, llm=make_client(provider))
    s = report.stats
    assert s["llm_enabled"] == 1 and s["llm_errors"] == 0
    assert s["findings_total"] == 16 and s["findings_logic"] == 2 and s["findings_verified"] == 2
    logic = {f.title: f for f in report.findings if f.category is FindingCategory.LOGIC}
    assert logic["Broken access control in is_admin"].verified
    assert logic["SQL injection in get_user"].severity is Severity.CRITICAL
    # Highest severity first: the confirmed SQL injection leads the report.
    assert report.findings[0].title == "SQL injection in get_user"
    sent = "\n".join(r.prompt for r in provider.requests)
    for raw in vulnerable_raw_secrets:
        assert raw not in sent
    assert json.loads(render_json(report, rules))["stats"]["llm_confirmed"] == 2


def test_agent_mode_clean_app_rejects_false_positive(clean_app: Path, rules: RulesConfig) -> None:
    report = run_scan(clean_app, load_limits(), rules, llm=make_client(FakeProvider(oracle)))
    assert report.findings == []
    assert report.stats["llm_candidates"] == 1 and report.stats["llm_rejected"] == 1


def test_run_scan_async_inside_event_loop(clean_app: Path, rules: RulesConfig) -> None:
    async def scan_twice():
        return await asyncio.gather(
            run_scan_async(clean_app, ScanLimits(), rules, llm=make_client(FakeProvider(oracle))),
            run_scan_async(clean_app, ScanLimits(), rules),
        )

    with_llm, without = asyncio.run(scan_twice())
    assert with_llm.stats["llm_enabled"] == 1 and without.stats["llm_enabled"] == 0


def test_limits_flow_through_the_pipeline(vulnerable_app: Path, rules: RulesConfig) -> None:
    report = run_scan(vulnerable_app, ScanLimits(max_files=2), rules)
    assert report.stats["collected_files"] == 2
    assert report.stats["skipped_max_files_exceeded"] >= 1
