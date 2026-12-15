"""Red -> Blue -> Analyst pipeline and the experience memory (offline)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from fakes import FakeProvider, make_client, oracle

from argus.deterministic import load_rules
from argus.models import ScanLimits
from argus.redblue import ExperienceStore, PatchAssessment, RiskVector, VerdictKind, run_agents
from argus.redblue.context import is_test_context

RULES = load_rules()


def run(target: Path, memory: ExperienceStore | None = None, llm=None, limits: ScanLimits | None = None):
    return asyncio.run(run_agents(target, limits or ScanLimits(), RULES, memory=memory, llm=llm))


def tree_digest(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*")) if p.is_file()
    }


@pytest.fixture
def memory(isolated_user_state: Path) -> ExperienceStore:
    return ExperienceStore(isolated_user_state)


@pytest.fixture
def app_copy(tmp_path: Path, vulnerable_app: Path) -> Path:
    return vulnerable_app


def by_vector(report, vector: RiskVector, file_path: str | None = None):
    return [h for h in report.hypotheses if h.vector is vector and (file_path is None or h.file_path == file_path)]


def test_red_finds_code_and_config_hypotheses(app_copy: Path, memory: ExperienceStore) -> None:
    report = run(app_copy, memory).report
    sqli = by_vector(report, RiskVector.SQL_INJECTION)
    assert [(h.file_path, h.line_start, h.source, h.cwe) for h in sqli] == [("app/views.py", 9, "red-heuristic", "CWE-89")]
    assert by_vector(report, RiskVector.BROKEN_ACCESS_CONTROL)[0].line_start == 14
    assert {h.file_path for h in by_vector(report, RiskVector.HARDCODED_SECRET)} >= {"app/views.py", "deploy/prod.env"}
    assert report.target_path == "vulnerable_app"
    assert len({h.id for h in report.hypotheses}) == len(report.hypotheses)


def test_clean_app_has_no_code_hypotheses(clean_app: Path, memory: ExperienceStore) -> None:
    report = run(clean_app, memory).report
    assert [h for h in report.hypotheses if h.source == "red-heuristic"] == []


def test_blue_patches_are_previews_and_never_touch_disk(app_copy: Path, memory: ExperienceStore) -> None:
    before = tree_digest(app_copy)
    result = run(app_copy, memory)
    assert tree_digest(app_copy) == before
    fixes = {(p.file_path, p.fix_id) for p in result.report.patches}
    assert {("app/views.py", "sql-parameterize"), ("app/views.py", "secret-from-env"),
            ("app/views.py", "role-allowlist"), ("config.yaml", "debug-off"),
            ("config.yaml", "tls-verify-on"), ("config/client.json", "tls-verify-on"),
            ("deploy/prod.env", "debug-off")} <= fixes
    sql = next(p for p in result.report.patches if p.fix_id == "sql-parameterize")
    assert '+    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()' in sql.diff
    assert sql.lines_changed == 2 and sql.risks


def test_patch_diffs_and_report_never_contain_raw_secrets(app_copy: Path, memory: ExperienceStore, vulnerable_raw_secrets) -> None:
    result = run(app_copy, memory)
    text = json.dumps(result.report.model_dump(mode="json"))
    for raw in vulnerable_raw_secrets:
        assert raw not in text
    secret_patch = next(p for p in result.report.patches if p.fix_id == "secret-from-env")
    assert '-SECRET_KEY = "u8***zd"' in secret_patch.diff
    assert "+import os" in secret_patch.diff
    # the server-side draft holds the real patched file (the user's own content)
    draft = next(d for d in result.drafts if d.proposal.id == secret_patch.id)
    assert 'SECRET_KEY = os.environ["SECRET_KEY"]' in draft.patched_text


def test_analyst_verdicts_and_patch_assessments(app_copy: Path, memory: ExperienceStore) -> None:
    report = run(app_copy, memory).report
    verdicts = {v.hypothesis_id: v for v in report.verdicts}
    assert len(verdicts) == len(report.hypotheses)
    sqli = by_vector(report, RiskVector.SQL_INJECTION)[0]
    v = verdicts[sqli.id]
    assert v.verdict is VerdictKind.CONFIRMED and v.patch_assessment is PatchAssessment.ACCEPT
    no_fix = [v for v in report.verdicts if v.patch_id is None]
    assert no_fix and all(v.patch_assessment is PatchAssessment.NO_PATCH for v in no_fix)


@pytest.mark.parametrize(
    ("path", "expected"),
    [("tests/test_api.py", True), ("src/app/fixtures/data.yaml", True), ("web/login.spec.ts", True),
     ("examples/demo.env", True), ("app/views.py", False), ("src/testing_utils.py", False)],
)
def test_test_context_detection(path: str, expected: bool) -> None:
    assert is_test_context(path) is expected


def test_analyst_discounts_test_and_fixture_files(tmp_path: Path, memory: ExperienceStore) -> None:
    root = tmp_path / "proj"
    (root / "tests" / "fixtures").mkdir(parents=True)
    (root / "tests" / "fixtures" / "settings.yaml").write_text("debug: true\n", encoding="utf-8")
    (root / "tests" / "test_db.py").write_text('cur.execute("SELECT 1 FROM t WHERE a = " + x)\n', encoding="utf-8")
    report = run(root, memory).report
    verdicts = {v.hypothesis_id: v for v in report.verdicts}
    for h in report.hypotheses:
        v = verdicts[h.id]
        assert v.test_context
        expected = VerdictKind.FALSE_POSITIVE if h.vector is RiskVector.DEBUG_ENABLED else VerdictKind.NEEDS_REVIEW
        assert v.verdict is expected
        if v.patch_id:
            assert v.patch_assessment is not PatchAssessment.ACCEPT


def test_memory_user_verdict_overrides_next_run(app_copy: Path, memory: ExperienceStore) -> None:
    first = run(app_copy, memory).report
    sqli = by_vector(first, RiskVector.SQL_INJECTION)[0]
    memory.record_user_verdict(sqli.fingerprint, "false_positive", vector=sqli.vector.value)
    second = run(app_copy, memory).report
    again = by_vector(second, RiskVector.SQL_INJECTION)[0]
    assert again.fingerprint == sqli.fingerprint  # stable across runs
    v = next(v for v in second.verdicts if v.hypothesis_id == again.id)
    assert v.verdict is VerdictKind.FALSE_POSITIVE and v.from_memory
    assert v.patch_assessment is PatchAssessment.REJECT
    assert second.stats["verdict_from_memory"] == 1


def test_fingerprint_is_independent_of_location(tmp_path: Path, app_copy: Path, memory: ExperienceStore) -> None:
    moved = tmp_path / "elsewhere" / "renamed"
    shutil.copytree(app_copy, moved)
    a = {h.fingerprint for h in run(app_copy, memory).report.hypotheses}
    b = {h.fingerprint for h in run(moved, memory).report.hypotheses}
    assert a == b


def test_memory_lives_in_state_dir_and_holds_no_code_or_secrets(
    app_copy: Path, memory: ExperienceStore, isolated_user_state: Path, vulnerable_raw_secrets
) -> None:
    run(app_copy, memory)
    db = isolated_user_state / "experience.db"
    assert db.is_file() and memory.path == db
    assert not list(app_copy.rglob("experience.db"))
    dump = "\n".join(sqlite3.connect(db).iterdump())
    for raw in vulnerable_raw_secrets + ("SELECT * FROM users", str(app_copy)):
        assert raw not in dump
    assert memory.stats()["cases"] > 0


def test_memory_tracks_patch_outcomes(memory: ExperienceStore) -> None:
    fp = "a" * 64
    memory.record_patch_outcome(fp, "sql_injection", "sql-parameterize", "applied")
    memory.record_patch_outcome(fp, "sql_injection", "sql-parameterize", "reverted")
    assert memory.fix_track_record()[("sql_injection", "sql-parameterize")] == {"applied": 1, "reverted": 1, "rejected": 0}
    with pytest.raises(ValueError):
        memory.record_patch_outcome(fp, "x", "y", "exploded")
    with pytest.raises(ValueError):
        memory.record_user_verdict(fp, "maybe")
    memory.clear()
    assert memory.stats()["cases"] == 0 and memory.stats()["patches_applied"] == 0


def test_runs_without_memory(app_copy: Path) -> None:
    assert run(app_copy, None).report.hypotheses


def test_run_respects_collector_filters(app_copy: Path, memory: ExperienceStore) -> None:
    report = run(app_copy, memory, limits=ScanLimits(exclude_globs=["config*", "deploy/**"])).report
    assert {h.file_path for h in report.hypotheses} == {"app/views.py"}


# --------------------------------------------------------------------------- #
# Optional LLM mode (fake provider, offline)
# --------------------------------------------------------------------------- #
def agent_oracle(request) -> str:
    agent = request.metadata.get("agent")
    if agent == "blue":
        line = int(next(l for l in request.prompt.splitlines() if l.startswith("Location:")).split("lines ")[1].split("-")[0])
        return json.dumps({"edits": [{"line": line, "new_text": "    return conn.execute(sql_safe(user_id))"}],
                           "description": "LLM fix", "risks": []})
    return oracle(request)


def test_llm_mode_adds_red_findings_and_analyst_checks(app_copy: Path, memory: ExperienceStore) -> None:
    provider = FakeProvider(agent_oracle)
    client = make_client(provider)
    result = run(app_copy, memory, llm=client)
    report = result.report
    assert report.llm_enabled and report.stats["llm_chunks"] >= 1
    agents = {r.metadata.get("agent") for r in provider.requests}
    assert {"auditor", "verifier"} <= agents
    # scanner-exact hypotheses are never sent to the LLM for a second opinion
    verified_ids = {r.metadata.get("finding_id") for r in provider.requests if r.metadata.get("agent") == "verifier"}
    scanner_ids = {h.id for h in report.hypotheses if h.source == "scanner"}
    assert not verified_ids & scanner_ids
    # every prompt is masked
    for r in provider.requests:
        assert "u8jzPde0IgxLd6GncfBAepfJBd0Kh8oOOL8dKLzd" not in r.prompt


def test_llm_patch_outside_window_is_refused(tmp_path: Path, memory: ExperienceStore) -> None:
    root = tmp_path / "p"
    root.mkdir()
    (root / "a.py").write_text("import os\n\nos.system('ls ' + name)\n" + "\n" * 30 + "x = 1\n", encoding="utf-8")

    def bad_blue(request):
        if request.metadata.get("agent") == "blue":
            return json.dumps({"edits": [{"line": 34, "new_text": "x = 2"}], "description": "", "risks": []})
        if request.metadata.get("agent") == "auditor":
            return json.dumps({"findings": []})
        return json.dumps({"verdict": "confirmed", "severity": "high", "reason": "ok"})

    report = run(root, memory, llm=make_client(FakeProvider(bad_blue))).report
    assert report.patches == []
    assert report.hypotheses[0].vector is RiskVector.COMMAND_INJECTION


def test_llm_patch_is_always_sent_to_review(tmp_path: Path, memory: ExperienceStore) -> None:
    root = tmp_path / "p"
    root.mkdir()
    (root / "a.py").write_text("import os\n\nos.system('ls ' + name)\n", encoding="utf-8")

    def blue(request):
        agent = request.metadata.get("agent")
        if agent == "blue":
            return json.dumps({"edits": [{"line": 3, "new_text": "subprocess.run(['ls', name], check=True)"}],
                               "description": "no shell", "risks": ["needs import subprocess"]})
        if agent == "auditor":
            return json.dumps({"findings": []})
        return json.dumps({"verdict": "confirmed", "severity": "high", "reason": "shell"})

    report = run(root, memory, llm=make_client(FakeProvider(blue))).report
    patch = report.patches[0]
    assert patch.source == "blue-llm"
    v = next(v for v in report.verdicts if v.patch_id == patch.id)
    assert v.verdict is VerdictKind.CONFIRMED and v.patch_assessment is PatchAssessment.NEEDS_REVIEW


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def test_cli_agents_prints_previews_and_changes_nothing(app_copy: Path, tmp_path: Path, isolated_user_state: Path) -> None:
    import io

    from argus.cli import main

    before = tree_digest(app_copy)
    out, err = io.StringIO(), io.StringIO()
    report_file = tmp_path / "agents.json"
    code = main(["agents", str(app_copy), "--diffs", "--json-out", str(report_file)], stdout=out, stderr=err)
    assert code == 0
    assert "No files were changed." in out.getvalue() and "+debug: false" in out.getvalue()
    assert tree_digest(app_copy) == before
    assert json.loads(report_file.read_text())["patches"]
    assert (isolated_user_state / "experience.db").is_file()


def test_cli_scan_filters_and_warnings(app_copy: Path, tmp_path: Path) -> None:
    import io

    from argus.cli import main

    out, err = io.StringIO(), io.StringIO()
    code = main(["scan", str(app_copy), "--exclude", "deploy/**", "--output-dir", str(tmp_path / "r"),
                 "--fail-on", "none"], stdout=out, stderr=err)
    assert code == 0 and "skipped" in out.getvalue()
    assert "Files larger than" in err.getvalue()
    assert main(["scan", str(app_copy), "--exclude", "../x"], stdout=out, stderr=err) == 2
