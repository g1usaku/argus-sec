"""HTTP layer: agent runs, patch apply, experience, scan filters/warnings, SHANNON."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from fakes import FakeProvider, make_client, oracle  # noqa: E402

from argus.api import ApiSettings, create_app  # noqa: E402
from argus.integrations.shannon import ACK_PHRASE, ShannonAdapter  # noqa: E402

LOCAL = ("127.0.0.1", 50000)
W = {"X-Argus-Client": "panel"}


def client_for(roots, *, client=LOCAL, shannon=None, factory=None, **kwargs) -> TestClient:
    app = create_app(ApiSettings(allowed_roots=roots, **kwargs), llm_factory=factory, shannon_adapter=shannon)
    return TestClient(app, base_url="http://127.0.0.1", client=client, raise_server_exceptions=False)


@pytest.fixture
def c(tmp_path: Path, vulnerable_app: Path) -> TestClient:
    return client_for([tmp_path])


def run_agents(c: TestClient, path: Path, **extra) -> dict:
    res = c.post("/api/v1/agents/runs", json={"path": str(path), **extra}, headers=W)
    assert res.status_code == 200, res.text
    return res.json()


# --------------------------------------------------------------------------- #
# /scans: filters, new limits, warnings
# --------------------------------------------------------------------------- #
def test_scan_filters_and_warnings(c: TestClient, vulnerable_app: Path) -> None:
    body = c.post("/scans", json={"path": str(vulnerable_app), "filters": {"exclude": ["deploy/**"]}}).json()
    skipped = {s["relative_path"]: s["reason"] for s in body["report"]["skipped_files"]}
    assert skipped["deploy"] == "excluded_pattern"
    assert [w["code"] for w in body["warnings"]] == ["file_too_large"]


def test_scan_without_cut_has_no_warnings_key(c: TestClient, clean_app: Path, tmp_path: Path) -> None:
    res = client_for([clean_app]).post("/scans", json={"path": str(clean_app)})
    assert "warnings" not in res.json()


def test_scan_new_limits_can_only_tighten(c: TestClient, vulnerable_app: Path) -> None:
    res = c.post("/scans", json={"path": str(vulnerable_app), "limits": {"max_total_bytes": 10**12}})
    assert res.status_code == 400 and "may not exceed" in res.json()["detail"]
    body = c.post("/scans", json={"path": str(vulnerable_app), "limits": {"max_files": 2}}).json()
    assert "max_files_exceeded" in {w["code"] for w in body["warnings"]}


@pytest.mark.parametrize("bad", [["../x"], [""], ["a"] * 51])
def test_scan_bad_filters_are_422(c: TestClient, vulnerable_app: Path, bad) -> None:
    assert c.post("/scans", json={"path": str(vulnerable_app), "filters": {"exclude": bad}}).status_code == 422


# --------------------------------------------------------------------------- #
# Agents + patches
# --------------------------------------------------------------------------- #
def test_agent_run_apply_and_revert_flow(c: TestClient, vulnerable_app: Path, vulnerable_raw_secrets) -> None:
    body = run_agents(c, vulnerable_app)
    report = body["report"]
    assert report["target_path"] == "vulnerable_app" and report["hypotheses"] and report["verdicts"]
    assert str(vulnerable_app) not in str(body)
    for raw in vulnerable_raw_secrets:
        assert raw not in str(body)
    patch = next(p for p in report["patches"] if p["fix_id"] == "debug-off" and p["file_path"] == "config.yaml")

    preview = c.get(f"/api/v1/patches/{patch['id']}").json()
    assert preview["state"] == "ready" and (vulnerable_app / "config.yaml").read_text().startswith("# Intentionally")

    assert c.post(f"/api/v1/patches/{patch['id']}/apply", json={"confirm": False}, headers=W).status_code == 400
    assert c.post(f"/api/v1/patches/{patch['id']}/apply", json={"confirm": True}).status_code == 403  # no header
    res = c.post(f"/api/v1/patches/{patch['id']}/apply", json={"confirm": True}, headers=W)
    assert res.status_code == 200 and res.json()["status"] == "applied"
    assert "debug: false" in (vulnerable_app / "config.yaml").read_text()
    assert c.get("/api/v1/experience").json()["experience"]["patches_applied"] == 1

    res = c.post(f"/api/v1/patches/{patch['id']}/revert", json={"confirm": True}, headers=W)
    assert res.status_code == 200 and "debug: true" in (vulnerable_app / "config.yaml").read_text()


def test_agent_run_outside_roots_is_403(tmp_path: Path, clean_app: Path) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    c = client_for([allowed])
    res = c.post("/api/v1/agents/runs", json={"path": str(clean_app)}, headers=W)
    assert res.status_code == 403
    res = c.post("/api/v1/agents/runs", json={"path": str(allowed / ".." / "..")}, headers=W)
    assert res.status_code == 403


def test_apply_after_root_revoked_is_403(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "settings.env").write_text("DEBUG=true\n")
    server_root = tmp_path / "server"
    server_root.mkdir()
    c = client_for([server_root])
    assert c.post("/api/v1/roots", json={"path": str(ws)}, headers=W).status_code == 201
    patch = run_agents(c, ws)["report"]["patches"][0]
    assert c.delete("/api/v1/roots", params={"path": str(ws)}, headers=W).status_code == 200
    res = c.post(f"/api/v1/patches/{patch['id']}/apply", json={"confirm": True}, headers=W)
    assert res.status_code == 403
    assert (ws / "settings.env").read_text() == "DEBUG=true\n"


@pytest.mark.parametrize("client_host", ["192.168.1.20", "10.0.0.5"])
def test_agent_endpoints_refuse_remote_clients(tmp_path: Path, vulnerable_app: Path, client_host: str) -> None:
    c = client_for([tmp_path], client=(client_host, 1))
    assert c.post("/api/v1/agents/runs", json={"path": str(vulnerable_app)}, headers=W).status_code == 403
    assert c.post("/api/v1/patches/PATCH-000000000000/apply", json={"confirm": True}, headers=W).status_code == 403
    assert c.get("/api/v1/integrations/shannon").status_code == 403


def test_agent_endpoints_off_when_ui_disabled(tmp_path: Path, vulnerable_app: Path) -> None:
    c = client_for([tmp_path], ui_enabled=False)
    res = c.post("/api/v1/agents/runs", json={"path": str(vulnerable_app)}, headers=W)
    assert res.status_code == 403 and "ARGUS_API_ENABLE_UI" in res.json()["detail"]


def test_cross_origin_apply_refused(c: TestClient) -> None:
    res = c.post("/api/v1/patches/PATCH-000000000000/apply", json={"confirm": True},
                 headers={**W, "Origin": "https://evil.example"})
    assert res.status_code == 403


@pytest.mark.parametrize("pid", ["PATCH-000000000000", "../../etc", "PATCH-zz"])
def test_unknown_patch_ids_are_404(c: TestClient, pid: str) -> None:
    assert c.get(f"/api/v1/patches/{pid}").status_code == 404


def test_agent_llm_needs_enabled_mode(c: TestClient, vulnerable_app: Path) -> None:
    res = c.post("/api/v1/agents/runs", json={"path": str(vulnerable_app), "llm": True}, headers=W)
    assert res.status_code == 403


def test_agent_llm_mode_with_fake_provider(tmp_path: Path, vulnerable_app: Path) -> None:
    def agents_oracle(request):  # the Blue agent proposes nothing; Auditor/Verifier as usual
        return '{"edits": []}' if request.metadata.get("agent") == "blue" else oracle(request)

    provider = FakeProvider(agents_oracle)
    c = client_for([tmp_path], llm_enabled=True, factory=lambda limits: make_client(provider))
    body = run_agents(c, vulnerable_app, llm=True, limits={"max_llm_context_chars": 50_000})
    assert body["report"]["llm_enabled"] and provider.requests


def test_feedback_and_forget(c: TestClient, vulnerable_app: Path) -> None:
    hyp = run_agents(c, vulnerable_app)["report"]["hypotheses"][0]
    res = c.post("/api/v1/experience/feedback", json={"fingerprint": hyp["fingerprint"], "verdict": "false_positive",
                                                       "vector": hyp["vector"]}, headers=W)
    assert res.status_code == 200 and res.json()["experience"]["user_false_positive"] == 1
    again = run_agents(c, vulnerable_app)["report"]
    v = next(v for v in again["verdicts"] if v["hypothesis_id"] == hyp["id"])
    assert v["verdict"] == "false_positive" and v["from_memory"]
    assert c.post("/api/v1/experience/feedback", json={"fingerprint": "x", "verdict": "confirmed"}, headers=W).status_code == 422
    assert c.delete("/api/v1/experience", headers=W).json()["experience"]["cases"] == 0


def test_experience_db_in_state_dir(c: TestClient, vulnerable_app: Path, isolated_user_state: Path) -> None:
    run_agents(c, vulnerable_app)
    assert (isolated_user_state / "experience.db").is_file()
    assert not list(vulnerable_app.rglob("*.db"))


# --------------------------------------------------------------------------- #
# SHANNON (optional)
# --------------------------------------------------------------------------- #
def test_server_starts_and_scans_without_shannon(tmp_path: Path, vulnerable_app: Path, monkeypatch) -> None:
    monkeypatch.delenv("ARGUS_SHANNON_CMD", raising=False)
    calls = []
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: calls.append(a))  # nothing may start a process
    c = client_for([tmp_path])
    status = c.get("/api/v1/integrations/shannon").json()
    assert status["configured"] is False and status["run_enabled"] is False and status["reasons"]
    assert c.post("/scans", json={"path": str(vulnerable_app)}).status_code == 200
    assert run_agents(c, vulnerable_app)["report"]["hypotheses"]
    res = c.post("/api/v1/integrations/shannon/runs", headers=W, json={
        "url": "http://127.0.0.1:3000", "repo_path": str(vulnerable_app), "confirm": True, "ack": ACK_PHRASE})
    assert res.status_code == 503
    assert calls == []


class FakeProc:
    def __init__(self) -> None:
        self.code = None

    def poll(self):
        return self.code

    def terminate(self) -> None:
        self.code = -15

    def kill(self) -> None:
        self.code = -9

    def wait(self):
        return self.code


def configured_shannon(tmp_path: Path, state: Path, launches: list) -> ShannonAdapter:
    exe = tmp_path / "shannon-bin"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)

    def launcher(argv, cwd, log):
        launches.append((argv, cwd))
        return FakeProc()

    return ShannonAdapter(state_dir=state, command=str(exe), enabled=True, launcher=launcher, which=lambda _: "/usr/bin/docker")


def test_shannon_manual_run_guards(tmp_path: Path, vulnerable_app: Path, isolated_user_state: Path) -> None:
    launches: list = []
    allowed = tmp_path / "allowed_area"
    allowed.mkdir()
    c = client_for([allowed, vulnerable_app], shannon=configured_shannon(tmp_path, isolated_user_state, launches))
    ok = {"url": "http://localhost:3000", "repo_path": str(vulnerable_app), "confirm": True, "ack": ACK_PHRASE}
    post = lambda body, headers=W: c.post("/api/v1/integrations/shannon/runs", json=body, headers=headers)  # noqa: E731

    assert post({**ok, "url": "https://example.com"}).status_code == 403
    assert post({**ok, "url": "http://10.0.0.5"}).status_code == 403
    assert post({**ok, "url": "http://user:pw@localhost"}).status_code == 403
    assert post({**ok, "repo_path": str(tmp_path)}).status_code == 403  # outside the allowed roots
    assert post({**ok, "confirm": False}).status_code == 400
    assert post({**ok, "ack": "yes"}).status_code == 400
    assert post(ok, headers={}).status_code == 403
    assert launches == []

    res = post(ok)
    assert res.status_code == 202
    job = res.json()
    argv, cwd = launches[0]
    assert argv[1:] == ["start", "-u", "http://localhost:3000", "-r", str(vulnerable_app.resolve())]
    assert post(ok).status_code == 429  # one at a time
    assert c.get(f"/api/v1/integrations/shannon/runs/{job['id']}").json()["state"] == "running"
    stopped = c.post(f"/api/v1/integrations/shannon/runs/{job['id']}/stop", headers=W).json()
    assert stopped["state"] == "failed"
    assert (isolated_user_state / "shannon" / f"{job['id']}.log").exists()
