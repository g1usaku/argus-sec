"""Stage 4 tests: chunker, LLM client envelope, Logic Auditor, Verifier, wiring.

Everything runs offline: a scripted fake provider plays the model, so results
are deterministic and no API key or network access is needed.
"""

from __future__ import annotations

import asyncio
import io
import json
import re
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest

from argus.agents import run_llm_agents
from argus.agents.anthropic_provider import AnthropicProvider
from argus.agents.auditor import AuditorResponse, LogicAuditor
from argus.agents.client import (
    LLMClient,
    LLMConfigError,
    LLMError,
    LLMRefusalError,
    LLMRequest,
    LLMResponseError,
    LLMTimeoutError,
    LLMTransientError,
    parse_json_response,
)
from argus.agents.verifier import Verifier
from argus.chunker import CodeChunk, chunk_file, chunk_files, split_lines
from argus.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main
from argus.collector import collect_files, load_limits
from argus.deterministic.rules import DEFAULT_RULES_PATH, RulesConfig, load_rules
from argus.models import FileItem, FindingCategory, ScanLimits, Severity
from argus.pipeline import run_scan
from argus.reporter import render_json, render_markdown

LINE_RE = re.compile(r"^\s*(\d+) \| (.*)$")


# --------------------------------------------------------------------------- #
# Helpers: fake provider and a scripted "security oracle"
# --------------------------------------------------------------------------- #
class FakeProvider:
    """Records requests, tracks concurrency, answers via ``handler``."""

    def __init__(self, handler: Callable[[LLMRequest], str], delay: float = 0.0) -> None:
        self.handler = handler
        self.delay = delay
        self.requests: list[LLMRequest] = []
        self.in_flight = 0
        self.max_in_flight = 0

    async def complete(self, request: LLMRequest) -> str:
        self.requests.append(request)
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            if self.delay:
                await asyncio.sleep(self.delay)
            return self.handler(request)
        finally:
            self.in_flight -= 1


def numbered_lines(prompt: str) -> dict[int, str]:
    return {int(m.group(1)): m.group(2) for line in prompt.splitlines() if (m := LINE_RE.match(line))}


def line_of(prompt: str, needle: str) -> int | None:
    return next((n for n, text in numbered_lines(prompt).items() if needle in text), None)


def oracle(request: LLMRequest) -> str:
    """Plays both agents for the fixture apps.

    Auditor: flags is_admin and the get_user query in *both* apps, so the clean
    app yields a false-positive candidate the Verifier has to reject.
    """
    prompt = request.prompt
    if request.metadata.get("agent") == "auditor":
        findings = []
        if (n := line_of(prompt, 'user.get("role")')) is not None:
            findings.append({
                "title": "Broken access control in is_admin",
                "description": "Any non-empty role string grants admin rights.",
                "severity": "medium",
                "line_start": n, "line_end": n,
                "recommendation": "Compare the role against an explicit allow-list, e.g. role == 'admin'.",
            })
        if (n := line_of(prompt, "conn.execute(")) is not None:
            findings.append({
                "title": "SQL injection in get_user",
                "description": "User input may reach the SQL query.",
                "severity": "high",
                "line_start": n, "line_end": n,
                "recommendation": "Use parameterised queries.",
            })
        return json.dumps({"findings": findings})

    # Verifier: decide on the candidate's title and the code it points at.
    title = next(line for line in prompt.splitlines() if line.startswith("- title: "))
    if "is_admin" in title:
        return json.dumps({"verdict": "confirmed", "severity": "high", "reason": "role is not checked"})
    if "WHERE id = ?" in prompt:
        return json.dumps({"verdict": "rejected", "severity": "info", "reason": "query is parameterised"})
    return json.dumps({"verdict": "confirmed", "severity": "critical", "reason": "string concatenation"})


async def _no_sleep(_: float) -> None:
    return None


def make_client(provider: FakeProvider, **kwargs) -> LLMClient:
    kwargs.setdefault("sleep", _no_sleep)
    return LLMClient(provider, **kwargs)


@pytest.fixture(scope="module")
def rules() -> RulesConfig:
    return load_rules(DEFAULT_RULES_PATH)


def make_item(root: Path, name: str, content: str, language: str | None = "python") -> FileItem:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return FileItem(path=path, relative_path=name, size_bytes=path.stat().st_size,
                    extension=path.suffix, language=language)


def collected(root: Path, name: str) -> FileItem:
    return next(f for f in collect_files(root, ScanLimits()).files if f.relative_path == name)


# --------------------------------------------------------------------------- #
# Chunker
# --------------------------------------------------------------------------- #
def test_small_file_is_one_chunk(clean_app: Path, rules: RulesConfig) -> None:
    item = collected(clean_app, "app/main.py")
    chunks = chunk_file(item, ScanLimits(), rules)
    original = (clean_app / "app" / "main.py").read_text(encoding="utf-8").splitlines()
    assert len(chunks) == 1
    c = chunks[0]
    assert (c.line_start, c.line_end) == (1, len(original))
    assert list(c.lines) == original
    assert c.numbered().splitlines()[0].endswith("| import os")


def test_chunks_respect_limit_and_line_numbers(tmp_path: Path, rules: RulesConfig) -> None:
    lines = [f"value_{i} = compute({i}) + other_function_call({i * 7})" for i in range(1, 121)]
    item = make_item(tmp_path, "big.py", "\n".join(lines) + "\n")
    limits = ScanLimits(max_chunk_chars=400)
    chunks = chunk_file(item, limits, rules)

    assert len(chunks) > 5
    covered: set[int] = set()
    for prev, cur in zip(chunks, chunks[1:]):
        assert cur.line_start > prev.line_start
        assert 0 <= prev.line_end - cur.line_start + 1 <= 3  # overlap of at most 3 lines
    for c in chunks:
        assert len(c.text) <= limits.max_chunk_chars
        assert len(c.lines) == c.line_end - c.line_start + 1
        for n in range(c.line_start, c.line_end + 1):
            assert c.line(n) == lines[n - 1]
        covered.update(range(c.line_start, c.line_end + 1))
    assert covered == set(range(1, len(lines) + 1))


def test_chunks_prefer_blank_line_boundaries() -> None:
    block = ["def f():", "    a = 1", "    b = 2", "    return a + b", ""]
    lines = block * 20
    pieces = split_lines(lines, max_chunk_chars=200, overlap_lines=0)
    assert len(pieces) > 2
    for _, piece in pieces[:-1]:
        assert piece[-1] == ""  # every cut lands after a blank line


def test_non_code_and_empty_files_are_skipped(tmp_path: Path, rules: RulesConfig) -> None:
    limits = ScanLimits()
    assert chunk_file(make_item(tmp_path, "c.yaml", "debug: true\n", "yaml"), limits, rules) == []
    assert chunk_file(make_item(tmp_path, "r.md", "# hi\n", "markdown"), limits, rules) == []
    assert chunk_file(make_item(tmp_path, "x.dat", "abc\n", None), limits, rules) == []
    assert chunk_file(make_item(tmp_path, "e.py", "\n\n   \n"), limits, rules) == []


def test_long_lines_become_placeholders(tmp_path: Path, rules: RulesConfig) -> None:
    item = make_item(tmp_path, "m.js", "a = 1\n" + "x" * 5000 + "\nb = 2\n", "javascript")
    (chunk,) = chunk_file(item, ScanLimits(), rules)
    assert chunk.line(2) == "<line omitted: 5000 characters>"
    assert chunk.line(3) == "b = 2"


def test_single_line_larger_than_budget_is_cut(tmp_path: Path, rules: RulesConfig) -> None:
    item = make_item(tmp_path, "w.py", "x = '" + "a" * 600 + "'\n")
    (chunk,) = chunk_file(item, ScanLimits(max_chunk_chars=200), rules)
    assert len(chunk.text) <= 200 and chunk.text.endswith("...")


def test_secrets_are_masked_before_reaching_the_llm(
    vulnerable_app: Path, rules: RulesConfig, vulnerable_raw_secrets
) -> None:
    item = collected(vulnerable_app, "app/views.py")
    (chunk,) = chunk_file(item, ScanLimits(), rules)
    assert 'SECRET_KEY = "u8***zd"' in chunk.text
    for raw in vulnerable_raw_secrets:
        assert raw not in chunk.text


def test_chunk_budget_cap(tmp_path: Path, rules: RulesConfig) -> None:
    files = [make_item(tmp_path, f"f{i}.py", f"x = {i}\n") for i in range(10)]
    assert len(chunk_files(files, ScanLimits(max_llm_chunks=4), rules)) == 4


# --------------------------------------------------------------------------- #
# LLM client envelope
# --------------------------------------------------------------------------- #
REQ = LLMRequest(system="s", prompt="p")


def test_concurrency_is_capped() -> None:
    provider = FakeProvider(lambda r: "{}", delay=0.02)
    client = make_client(provider, max_concurrency=2)

    async def run() -> None:
        await asyncio.gather(*(client.complete(REQ) for _ in range(10)))

    asyncio.run(run())
    assert len(provider.requests) == 10
    assert provider.max_in_flight == 2


def test_limits_drive_concurrency(vulnerable_app: Path, rules: RulesConfig) -> None:
    limits = ScanLimits(max_concurrent_llm_requests=1, max_chunk_chars=200)
    provider = FakeProvider(oracle, delay=0.01)
    client = make_client(provider, max_concurrency=limits.max_concurrent_llm_requests)
    files = collect_files(vulnerable_app, limits).files
    asyncio.run(run_llm_agents(files, limits, rules, client))
    assert len(provider.requests) > 1
    assert provider.max_in_flight == 1


def test_transient_errors_are_retried_with_backoff() -> None:
    attempts = {"n": 0}

    def flaky(_: LLMRequest) -> str:
        attempts["n"] += 1
        if attempts["n"] <= 2:
            raise LLMTransientError("overloaded")
        return "ok"

    sleeps: list[float] = []

    async def record_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    client = LLMClient(FakeProvider(flaky), max_retries=2, backoff_base_s=1.0, sleep=record_sleep)
    assert asyncio.run(client.complete(REQ)) == "ok"
    assert sleeps == [1.0, 2.0]
    assert (client.stats.attempts, client.stats.retries) == (3, 2)


def test_retries_are_bounded() -> None:
    def always_down(_: LLMRequest) -> str:
        raise LLMTransientError("down")

    client = make_client(FakeProvider(always_down), max_retries=2)
    with pytest.raises(LLMTransientError):
        asyncio.run(client.complete(REQ))
    assert client.stats.attempts == 3


def test_timeout() -> None:
    client = make_client(FakeProvider(lambda r: "late", delay=1.0), timeout_s=0.05, max_retries=0)
    with pytest.raises(LLMTimeoutError):
        asyncio.run(client.complete(REQ))


@pytest.mark.parametrize("error", [LLMRefusalError("no"), LLMResponseError("bad"), LLMConfigError("key")])
def test_permanent_errors_are_not_retried(error: LLMError) -> None:
    def fail(_: LLMRequest) -> str:
        raise error

    client = make_client(FakeProvider(fail), max_retries=3)
    with pytest.raises(type(error)):
        asyncio.run(client.complete(REQ))
    assert client.stats.attempts == 1


@pytest.mark.parametrize("text", ['{"findings": []}', '```json\n{"findings": []}\n```', "  {\"findings\": []}\n"])
def test_parse_json_accepts_bare_or_fenced(text: str) -> None:
    assert parse_json_response(text, AuditorResponse).findings == []


@pytest.mark.parametrize(
    "text",
    [
        "Sure! Here are the findings: {\"findings\": []}",
        "not json at all",
        '{"findings": [{"title": "x"}]}',  # missing required fields
        '{"findings": [{"title": "abc", "description": "d", "severity": "urgent", "line_start": 1, "line_end": 1}]}',
        "[" * 10,
        '{"findings": []}' + " " * 300_000,
    ],
)
def test_parse_json_rejects_broken_answers(text: str) -> None:
    with pytest.raises(LLMResponseError):
        parse_json_response(text, AuditorResponse)


# --------------------------------------------------------------------------- #
# Logic Auditor + Verifier
# --------------------------------------------------------------------------- #
def _views_chunk(vulnerable_app: Path, rules: RulesConfig) -> CodeChunk:
    return chunk_file(collected(vulnerable_app, "app/views.py"), ScanLimits(), rules)[0]


def test_auditor_builds_findings_with_exact_lines(vulnerable_app: Path, rules: RulesConfig) -> None:
    chunk = _views_chunk(vulnerable_app, rules)
    result = asyncio.run(LogicAuditor(make_client(FakeProvider(oracle))).audit([chunk]))
    by_title = {f.title: f for f in result.findings}
    f = by_title["Broken access control in is_admin"]
    assert f.category is FindingCategory.LOGIC
    assert (f.file_path, f.line_start, f.line_end) == ("app/views.py", 14, 14)
    assert f.snippet == '    return bool(user.get("role"))'
    assert f.verified is False and f.recommendation
    assert result.chunks_audited == 1 and result.errors == []


def test_auditor_drops_out_of_range_lines(vulnerable_app: Path, rules: RulesConfig) -> None:
    answer = {"findings": [{"title": "Ghost bug", "description": "d", "severity": "high",
                            "line_start": 500, "line_end": 501}]}
    client = make_client(FakeProvider(lambda r: json.dumps(answer)))
    result = asyncio.run(LogicAuditor(client).audit([_views_chunk(vulnerable_app, rules)]))
    assert result.findings == [] and result.dropped_candidates == 1


def test_broken_model_output_is_contained(vulnerable_app: Path, rules: RulesConfig) -> None:
    client = make_client(FakeProvider(lambda r: "I think the code is fine :)"))
    result = asyncio.run(LogicAuditor(client).audit([_views_chunk(vulnerable_app, rules)]))
    assert result.findings == [] and result.chunks_audited == 0
    assert len(result.errors) == 1 and "LLMResponseError" in result.errors[0]


def test_config_errors_fail_fast(vulnerable_app: Path, rules: RulesConfig) -> None:
    def no_key(_: LLMRequest) -> str:
        raise LLMConfigError("credentials rejected")

    client = make_client(FakeProvider(no_key))
    with pytest.raises(LLMConfigError):
        asyncio.run(LogicAuditor(client).audit([_views_chunk(vulnerable_app, rules)]))


def test_agents_confirm_real_bug_and_reject_false_positive(
    vulnerable_app: Path, clean_app: Path, rules: RulesConfig
) -> None:
    limits = ScanLimits()

    vuln = asyncio.run(run_llm_agents(collect_files(vulnerable_app, limits).files, limits, rules,
                                      make_client(FakeProvider(oracle))))
    by_title = {f.title: f for f in vuln.findings}
    is_admin = by_title["Broken access control in is_admin"]
    assert is_admin.verified is True
    assert is_admin.severity is Severity.HIGH  # upgraded by the Verifier
    assert "Verifier: role is not checked" in is_admin.description
    assert by_title["SQL injection in get_user"].severity is Severity.CRITICAL
    assert vuln.stats["llm_confirmed"] == 2 and vuln.stats["llm_rejected"] == 0

    clean = asyncio.run(run_llm_agents(collect_files(clean_app, limits).files, limits, rules,
                                       make_client(FakeProvider(oracle))))
    assert clean.findings == []
    assert clean.stats["llm_candidates"] == 1 and clean.stats["llm_rejected"] == 1


def test_uncertain_verdicts_are_dropped(vulnerable_app: Path, rules: RulesConfig) -> None:
    def handler(r: LLMRequest) -> str:
        if r.metadata["agent"] == "auditor":
            return oracle(r)
        return json.dumps({"verdict": "uncertain", "reason": "depends on caller"})

    result = asyncio.run(run_llm_agents(collect_files(vulnerable_app, ScanLimits()).files,
                                        ScanLimits(), rules, make_client(FakeProvider(handler))))
    assert result.findings == [] and result.stats["llm_uncertain"] == 2


def test_verifier_failure_keeps_finding_unverified(vulnerable_app: Path, rules: RulesConfig) -> None:
    chunk = _views_chunk(vulnerable_app, rules)
    audit = asyncio.run(LogicAuditor(make_client(FakeProvider(oracle))).audit([chunk]))
    broken = make_client(FakeProvider(lambda r: "garbage"))
    result = asyncio.run(Verifier(broken).verify(audit.findings, [chunk]))
    assert len(result.findings) == len(audit.findings) == 2
    assert all(not f.verified and "Not verified" in f.description for f in result.findings)
    assert len(result.errors) == 2


def test_no_raw_secret_is_ever_sent_to_the_model(
    vulnerable_app: Path, rules: RulesConfig, vulnerable_raw_secrets
) -> None:
    provider = FakeProvider(oracle)
    asyncio.run(run_llm_agents(collect_files(vulnerable_app, ScanLimits()).files, ScanLimits(),
                               rules, make_client(provider)))
    sent = "\n".join(r.system + r.prompt for r in provider.requests)
    assert "<code>" in sent
    for raw in vulnerable_raw_secrets:
        assert raw not in sent


# --------------------------------------------------------------------------- #
# Pipeline and CLI wiring
# --------------------------------------------------------------------------- #
def test_run_scan_with_llm(vulnerable_app: Path, rules: RulesConfig, vulnerable_raw_secrets) -> None:
    report = run_scan(vulnerable_app, load_limits(), rules, llm=make_client(FakeProvider(oracle)))
    logic = [f for f in report.findings if f.category is FindingCategory.LOGIC]
    assert len(logic) == 2 and all(f.verified for f in logic)
    assert report.stats["findings_total"] == 16  # 14 deterministic + 2 confirmed logic
    assert report.stats["findings_logic"] == 2 and report.stats["findings_verified"] == 2
    assert report.stats["llm_enabled"] == 1
    md, js = render_markdown(report, rules), render_json(report, rules)
    assert "LLM agents" in md and "Broken access control in is\\_admin" in md
    for raw in vulnerable_raw_secrets:
        assert raw not in md and raw not in js


def test_run_scan_default_is_deterministic(clean_app: Path, rules: RulesConfig) -> None:
    report = run_scan(clean_app, load_limits(), rules)
    assert report.stats["llm_enabled"] == 0
    assert not any(k.startswith("llm_chunks") for k in report.stats)
    assert "deterministic only" in render_markdown(report, rules)


def _cli(*args: str, factory=None) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    return main(list(args), stdout=out, stderr=err, llm_factory=factory), out.getvalue(), err.getvalue()


def test_cli_llm_flag(vulnerable_app: Path, tmp_path: Path) -> None:
    provider = FakeProvider(oracle)

    def factory(limits: ScanLimits) -> LLMClient:
        return make_client(provider, max_concurrency=limits.max_concurrent_llm_requests)

    code, out, _ = _cli("scan", str(vulnerable_app), "--output-dir", str(tmp_path), "--llm", factory=factory)
    assert code == EXIT_FINDINGS
    assert "LLM agents:" in out and "2 confirmed" in out
    md = (tmp_path / "vulnerable_app.argus.md").read_text("utf-8")
    assert "Broken access control in is\\_admin" in md and "**Verified:** yes" in md


def test_cli_without_llm_never_builds_a_client(clean_app: Path, tmp_path: Path) -> None:
    def factory(_: ScanLimits) -> LLMClient:
        raise AssertionError("LLM client must not be built without --llm")

    code, _, _ = _cli("scan", str(clean_app), "--output-dir", str(tmp_path), factory=factory)
    assert code == EXIT_OK


def test_cli_llm_config_error(clean_app: Path, tmp_path: Path) -> None:
    def factory(_: ScanLimits) -> LLMClient:
        raise LLMConfigError("LLM mode needs the 'anthropic' package")

    code, _, err = _cli("scan", str(clean_app), "--output-dir", str(tmp_path), "--llm", factory=factory)
    assert code == EXIT_USAGE and "LLM config error" in err


def test_cli_warns_on_llm_errors(clean_app: Path, tmp_path: Path) -> None:
    code, _, err = _cli("scan", str(clean_app), "--output-dir", str(tmp_path), "--llm",
                        factory=lambda limits: make_client(FakeProvider(lambda r: "nope")))
    assert code == EXIT_OK and "LLM call(s) failed" in err


# --------------------------------------------------------------------------- #
# Anthropic provider (fake SDK client: no network, no key)
# --------------------------------------------------------------------------- #
class FakeMessages:
    def __init__(self, response=None, error: Exception | None = None) -> None:
        self.response, self.error, self.kwargs = response, error, None

    async def create(self, **kwargs):
        self.kwargs = kwargs
        if self.error:
            raise self.error
        return self.response


def _sdk(response=None, error=None) -> tuple[SimpleNamespace, FakeMessages]:
    messages = FakeMessages(response, error)
    return SimpleNamespace(beta=SimpleNamespace(messages=messages)), messages


def _response(stop_reason: str, *texts: str) -> SimpleNamespace:
    blocks = [SimpleNamespace(type="thinking", thinking="")] + [SimpleNamespace(type="text", text=t) for t in texts]
    return SimpleNamespace(stop_reason=stop_reason, content=blocks)


def test_anthropic_provider_request_and_text() -> None:
    sdk, messages = _sdk(_response("end_turn", '{"findings": ', "[]}"))
    provider = AnthropicProvider(client=sdk, effort="high")
    text = asyncio.run(provider.complete(LLMRequest(system="sys", prompt="code", max_tokens=1234)))
    assert text == '{"findings": []}'
    kw = messages.kwargs
    assert kw["model"] == "claude-opus-5-5" and kw["max_tokens"] == 1234
    assert kw["system"] == "sys" and kw["messages"] == [{"role": "user", "content": "code"}]
    assert kw["output_config"] == {"effort": "high"}
    assert kw["fallbacks"] == "default" and kw["betas"] == ["server-side-fallback-2026-07-01"]


@pytest.mark.parametrize(
    ("response", "error"),
    [(_response("refusal"), LLMRefusalError), (_response("max_tokens", "{"), LLMResponseError),
     (_response("end_turn", "  "), LLMResponseError)],
)
def test_anthropic_provider_bad_stops(response, error) -> None:
    sdk, _ = _sdk(response)
    with pytest.raises(error):
        asyncio.run(AnthropicProvider(client=sdk).complete(REQ))


def test_anthropic_provider_maps_unknown_errors() -> None:
    sdk, _ = _sdk(error=RuntimeError("boom"))
    with pytest.raises(LLMError):
        asyncio.run(AnthropicProvider(client=sdk).complete(REQ))


def test_anthropic_provider_rejects_bad_effort() -> None:
    with pytest.raises(LLMConfigError):
        AnthropicProvider(client=object(), effort="turbo")


def test_anthropic_sdk_errors_are_classified() -> None:
    anthropic = pytest.importorskip("anthropic")
    httpx = pytest.importorskip("httpx2")
    from argus.agents.anthropic_provider import _map_error

    request = httpx.Request("POST", "https://api.invalid/v1/messages")

    def status(cls, code: int):
        return cls("error", response=httpx.Response(code, request=request), body=None)

    assert isinstance(_map_error(status(anthropic.RateLimitError, 429)), LLMTransientError)
    assert isinstance(_map_error(status(anthropic.APIStatusError, 529)), LLMTransientError)
    assert isinstance(_map_error(status(anthropic.AuthenticationError, 401)), LLMConfigError)
    assert type(_map_error(status(anthropic.BadRequestError, 400))) is LLMError
    assert isinstance(_map_error(anthropic.APITimeoutError(request=request)), LLMTimeoutError)
