"""HTTP API tests (FastAPI TestClient, fully offline)."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("fastapi.testclient")

from fastapi.testclient import TestClient  # noqa: E402

from fakes import FakeProvider, make_client, oracle  # noqa: E402

from argus import api as api_module  # noqa: E402
from argus.agents.client import LLMConfigError  # noqa: E402
from argus.api import ApiSettings, create_app  # noqa: E402
from argus.collector import LimitsConfigError  # noqa: E402
from argus.deterministic.rules import RulesConfigError  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def roots(tmp_path: Path, clean_app: Path, vulnerable_app: Path) -> list[Path]:
    # vulnerable_app lives in tmp_path (generated copy), clean_app in the repo.
    return [tmp_path, clean_app]


def client_for(roots: list[Path], *, llm: bool = False, factory=None, **kwargs) -> TestClient:
    settings = ApiSettings(allowed_roots=roots, llm_enabled=llm, **kwargs)
    app = create_app(settings, llm_factory=factory)
    return TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False)


def test_health(roots: list[Path]) -> None:
    res = client_for(roots).get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok" and body["llm_available"] is False and body["version"]


def test_scan_vulnerable_app(roots: list[Path], vulnerable_app: Path, vulnerable_raw_secrets) -> None:
    res = client_for(roots).post("/scans", json={"path": str(vulnerable_app)})
    assert res.status_code == 200
    body = res.json()
    s = body["summary"]
    assert s["findings_total"] == 14 and s["max_severity"] == "high" and s["llm_enabled"] is False
    assert s["findings_by_category"] == {"secret": 4, "config": 10, "logic": 0}
    report = body["report"]
    assert report["target_path"] == "vulnerable_app"  # no absolute server paths
    assert len(report["findings"]) == 14
    assert "markdown" not in body
    assert str(vulnerable_app) not in res.text
    for raw in vulnerable_raw_secrets:
        assert raw not in res.text


def test_scan_clean_app_markdown(roots: list[Path], clean_app: Path) -> None:
    res = client_for(roots).post("/scans", json={"path": str(clean_app), "format": "markdown"})
    assert res.status_code == 200
    body = res.json()
    assert body["summary"]["findings_total"] == 0 and body["summary"]["max_severity"] is None
    assert "report" not in body and "No findings." in body["markdown"]


def test_scan_both_formats(roots: list[Path], clean_app: Path) -> None:
    body = client_for(roots).post("/scans", json={"path": str(clean_app), "format": "both"}).json()
    assert body["report"]["findings"] == [] and body["markdown"].startswith("# ARGUS")


@pytest.mark.parametrize(
    ("payload", "status"),
    [
        ({}, 422),
        ({"path": ""}, 422),
        ({"path": "   "}, 422),
        ({"path": "a\x00b"}, 422),
        ({"path": "x" * 5000}, 422),
        ({"path": ".", "format": "xml"}, 422),
        ({"path": ".", "unknown": 1}, 422),
        ({"path": ".", "limits": {"max_files": -1}}, 422),
    ],
)
def test_invalid_requests(roots: list[Path], payload: dict, status: int) -> None:
    res = client_for(roots).post("/scans", json=payload)
    assert res.status_code == status
    assert '"input"' not in res.text  # submitted values are never echoed


def test_validation_errors_do_not_echo_input(roots: list[Path]) -> None:
    token = "gh" + "p_" + "Q7rZk2Lm9PvT4wN8bY3cF6hJ1sD5gR0aKq7M"
    res = client_for(roots).post("/scans", json={"path": ".", "format": token})
    assert res.status_code == 422 and token not in res.text


def test_missing_path_is_404(roots: list[Path], tmp_path: Path) -> None:
    res = client_for(roots).post("/scans", json={"path": str(tmp_path / "missing")})
    assert res.status_code == 404 and res.json() == {"detail": "path does not exist"}


def test_file_path_is_400(roots: list[Path], tmp_path: Path) -> None:
    f = tmp_path / "file.txt"
    f.write_text("x", encoding="utf-8")
    res = client_for(roots).post("/scans", json={"path": str(f)})
    assert res.status_code == 400 and res.json()["detail"] == "path is not a directory"


def test_path_outside_allowed_roots_is_403(clean_app: Path, tmp_path: Path) -> None:
    res = client_for([clean_app]).post("/scans", json={"path": str(tmp_path)})
    assert res.status_code == 403


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
def test_symlink_escape_is_403(tmp_path: Path) -> None:
    allowed = tmp_path / "allowed"
    secret_dir = tmp_path / "private"
    allowed.mkdir()
    secret_dir.mkdir()
    try:
        (allowed / "escape").symlink_to(secret_dir, target_is_directory=True)
    except OSError:
        pytest.skip("cannot create symlinks")
    res = client_for([allowed]).post("/scans", json={"path": str(allowed / "escape")})
    assert res.status_code == 403


def test_relative_traversal_is_403(clean_app: Path) -> None:
    res = client_for([clean_app]).post("/scans", json={"path": str(clean_app / ".." / "..")})
    assert res.status_code == 403


def test_limits_can_only_tighten(roots: list[Path], vulnerable_app: Path) -> None:
    c = client_for(roots)
    ok = c.post("/scans", json={"path": str(vulnerable_app), "limits": {"max_files": 2}})
    assert ok.status_code == 200 and ok.json()["summary"]["files_collected"] == 2
    too_big = c.post("/scans", json={"path": str(vulnerable_app), "limits": {"max_files": 10**6}})
    assert too_big.status_code == 400 and "may not exceed" in too_big.json()["detail"]


def test_llm_disabled_by_default(roots: list[Path], clean_app: Path) -> None:
    def factory(_):
        raise AssertionError("must not build an LLM client")

    res = client_for(roots, factory=factory).post("/scans", json={"path": str(clean_app), "llm": True})
    assert res.status_code == 403


def test_llm_mode_with_fake_provider(roots: list[Path], vulnerable_app: Path, vulnerable_raw_secrets) -> None:
    provider = FakeProvider(oracle)
    c = client_for(roots, llm=True, factory=lambda limits: make_client(provider))
    assert c.get("/health").json()["llm_available"] is True
    res = c.post("/scans", json={"path": str(vulnerable_app), "llm": True})
    assert res.status_code == 200
    s = res.json()["summary"]
    assert s["llm_enabled"] is True and s["findings_by_category"]["logic"] == 2
    assert s["findings_verified"] == 2 and s["max_severity"] == "critical"
    for raw in vulnerable_raw_secrets:
        assert raw not in res.text


def test_llm_not_requested_means_no_calls(roots: list[Path], clean_app: Path) -> None:
    provider = FakeProvider(oracle)
    c = client_for(roots, llm=True, factory=lambda limits: make_client(provider))
    assert c.post("/scans", json={"path": str(clean_app)}).status_code == 200
    assert provider.requests == []


def test_llm_misconfigured_is_503(roots: list[Path], clean_app: Path) -> None:
    def factory(_):
        raise LLMConfigError("no credentials")

    res = client_for(roots, llm=True, factory=factory).post("/scans", json={"path": str(clean_app), "llm": True})
    assert res.status_code == 503 and "credentials" not in res.text


def test_concurrent_scan_gets_429(roots: list[Path], clean_app: Path) -> None:
    started, release = threading.Event(), threading.Event()

    def slow_factory(limits):
        started.set()
        release.wait(5)
        return make_client(FakeProvider(oracle))

    c = client_for(roots, llm=True, factory=slow_factory)
    results: list[int] = []
    t = threading.Thread(target=lambda: results.append(
        c.post("/scans", json={"path": str(clean_app), "llm": True}).status_code))
    t.start()
    assert started.wait(5)
    second = c.post("/scans", json={"path": str(clean_app)})
    release.set()
    t.join(10)
    assert second.status_code == 429 and results == [200]


def test_unexpected_errors_are_generic_500(roots: list[Path], clean_app: Path, monkeypatch) -> None:
    def boom(*args, **kwargs):
        raise RuntimeError("/very/secret/internal/path exploded")

    monkeypatch.setattr(api_module, "run_scan", boom)
    res = client_for(roots).post("/scans", json={"path": str(clean_app)})
    assert res.status_code == 500 and res.json() == {"detail": "internal error"}
    assert "secret/internal" not in res.text


def test_broken_server_config_fails_at_startup(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("nope: [\n", encoding="utf-8")
    with pytest.raises(RulesConfigError):
        create_app(ApiSettings(rules_path=bad))
    with pytest.raises(LimitsConfigError):
        create_app(ApiSettings(limits_path=bad))


def test_settings_from_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ARGUS_API_ALLOWED_ROOTS", os.pathsep.join([str(tmp_path), str(REPO_ROOT)]))
    monkeypatch.setenv("ARGUS_API_ENABLE_LLM", "1")
    monkeypatch.setenv("ARGUS_API_MAX_CONCURRENT_SCANS", "3")
    s = ApiSettings.from_env()
    assert s.allowed_roots == [tmp_path, REPO_ROOT]
    assert s.llm_enabled is True and s.max_concurrent_scans == 3


def test_openapi_lists_endpoints(roots: list[Path]) -> None:
    paths = json.loads(client_for(roots).get("/openapi.json").text)["paths"]
    assert {"/health", "/scans"} <= set(paths)
