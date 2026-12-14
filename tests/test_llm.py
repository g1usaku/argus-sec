"""LLM mode switch from the web panel (GET/PATCH /api/v1/llm), fully offline.

Each test has its own ARGUS_STATE_DIR (autouse fixture in conftest.py); the
provider is a fake, so no network and no real key are ever used.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("fastapi.testclient")

from fastapi.testclient import TestClient  # noqa: E402

from fakes import FakeProvider, make_client, oracle  # noqa: E402

from argus import api as api_module  # noqa: E402
from argus.api import ApiSettings, create_app  # noqa: E402

LOCAL = ("127.0.0.1", 50000)
WRITE = {"X-Argus-Client": "panel"}
KEY = "sk-ant-test-" + "0123456789abcdef" + "WXYZ"


@pytest.fixture(autouse=True)
def no_env_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ARGUS_API_ENABLE_LLM"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def provider() -> FakeProvider:
    return FakeProvider(oracle)


def client_for(roots: list[Path], provider: FakeProvider | None = None, *, client=LOCAL, **kwargs) -> TestClient:
    factory = (lambda limits: make_client(provider)) if provider is not None else None
    app = create_app(ApiSettings(allowed_roots=roots, **kwargs), llm_factory=factory)
    return TestClient(app, base_url="http://127.0.0.1", client=client, raise_server_exceptions=False)


def state(state_dir: Path) -> dict:
    return json.loads((state_dir / "state.json").read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- #
# Status and switching
# --------------------------------------------------------------------------- #
def test_default_status(clean_app: Path) -> None:
    body = client_for([clean_app]).get("/api/v1/llm").json()
    assert body == {
        "enabled": False, "source": "env", "env_enabled": False, "user_choice": None,
        "configured_provider": "anthropic", "provider_installed": body["provider_installed"],
        "has_api_key": False, "key_source": None, "key_hint": None,
    }


def test_toggle_applies_to_next_scan_without_restart(
    clean_app: Path, vulnerable_app: Path, provider: FakeProvider, isolated_user_state: Path
) -> None:
    c = client_for([clean_app, vulnerable_app.parent], provider)
    assert c.post("/scans", json={"path": str(clean_app), "llm": True}).status_code == 403

    on = c.patch("/api/v1/llm", json={"enabled": True}, headers=WRITE)
    assert on.status_code == 200 and on.json()["enabled"] is True and on.json()["source"] == "user"
    assert c.get("/health").json()["llm_available"] is True
    assert c.get("/ui/config").json()["llm_available"] is True
    res = c.post("/scans", json={"path": str(vulnerable_app), "llm": True})
    assert res.status_code == 200 and res.json()["summary"]["llm_enabled"] is True
    assert provider.requests  # the (fake) agents really ran
    assert state(isolated_user_state)["llm"]["enabled"] is True

    off = c.patch("/api/v1/llm", json={"enabled": False}, headers=WRITE)
    assert off.json()["enabled"] is False
    assert c.post("/scans", json={"path": str(clean_app), "llm": True}).status_code == 403
    assert c.get("/health").json()["llm_available"] is False


def test_per_scan_opt_in_still_required(clean_app: Path, provider: FakeProvider) -> None:
    c = client_for([clean_app], provider)
    c.patch("/api/v1/llm", json={"enabled": True}, headers=WRITE)
    res = c.post("/scans", json={"path": str(clean_app)})
    assert res.status_code == 200 and res.json()["summary"]["llm_enabled"] is False
    assert provider.requests == []


def test_env_flag_still_works_and_user_can_override(clean_app: Path, provider: FakeProvider) -> None:
    c = client_for([clean_app], provider, llm_enabled=True)  # ARGUS_API_ENABLE_LLM=1
    body = c.get("/api/v1/llm").json()
    assert body["enabled"] is True and body["source"] == "env" and body["env_enabled"] is True
    assert c.post("/scans", json={"path": str(clean_app), "llm": True}).status_code == 200

    c.patch("/api/v1/llm", json={"enabled": False}, headers=WRITE)  # explicit "off" wins
    assert c.post("/scans", json={"path": str(clean_app), "llm": True}).status_code == 403

    back = c.patch("/api/v1/llm", json={"enabled": None}, headers=WRITE)  # back to the env default
    assert back.json()["enabled"] is True and back.json()["source"] == "env"


def test_choice_survives_app_restart(clean_app: Path) -> None:
    client_for([clean_app]).patch("/api/v1/llm", json={"enabled": True}, headers=WRITE)
    assert client_for([clean_app]).get("/api/v1/llm").json()["enabled"] is True


def test_settings_are_isolated_per_state_dir(clean_app: Path, tmp_path: Path) -> None:
    alice = client_for([clean_app], state_dir=tmp_path / "alice")
    bob = client_for([clean_app], state_dir=tmp_path / "bob")
    alice.patch("/api/v1/llm", json={"enabled": True, "api_key": KEY}, headers=WRITE)
    assert alice.get("/api/v1/llm").json()["enabled"] is True
    bob_status = bob.get("/api/v1/llm").json()
    assert bob_status["enabled"] is False and bob_status["has_api_key"] is False
    assert KEY not in (tmp_path / "bob" / "state.json").read_text(encoding="utf-8")


def test_settings_are_isolated_via_env(clean_app: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARGUS_STATE_DIR", str(tmp_path / "one"))
    client_for([clean_app]).patch("/api/v1/llm", json={"enabled": True}, headers=WRITE)
    monkeypatch.setenv("ARGUS_STATE_DIR", str(tmp_path / "two"))
    assert client_for([clean_app]).get("/api/v1/llm").json()["enabled"] is False


# --------------------------------------------------------------------------- #
# API key
# --------------------------------------------------------------------------- #
def test_save_and_clear_key(clean_app: Path, isolated_user_state: Path) -> None:
    c = client_for([clean_app])
    res = c.patch("/api/v1/llm", json={"api_key": f"  {KEY}  "}, headers=WRITE)
    assert res.status_code == 200
    body = res.json()
    assert body["has_api_key"] is True and body["key_source"] == "state" and body["key_hint"] == "…WXYZ"
    assert body["enabled"] is False  # saving a key does not switch the mode on
    assert KEY not in res.text and KEY not in c.get("/api/v1/llm").text
    for path in ("/health", "/ui/config", "/api/v1/settings", "/api/v1/roots"):
        assert KEY not in c.get(path).text
    assert state(isolated_user_state)["llm"]["api_key"] == KEY
    if os.name != "nt":
        assert ((isolated_user_state / "state.json").stat().st_mode & 0o777) == 0o600

    cleared = c.patch("/api/v1/llm", json={"api_key": None}, headers=WRITE).json()
    assert cleared["has_api_key"] is False and cleared["key_hint"] is None
    assert state(isolated_user_state)["llm"]["api_key"] is None


def test_env_key_is_reported_not_returned(clean_app: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    res = client_for([clean_app]).get("/api/v1/llm")
    assert res.json()["key_source"] == "env" and res.json()["key_hint"] == "…WXYZ"
    assert KEY not in res.text


def test_saved_key_is_passed_to_the_default_factory(
    clean_app: Path, provider: FakeProvider, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str | None] = []

    def fake_default(limits, api_key=None):
        seen.append(api_key)
        return make_client(provider)

    monkeypatch.setattr(api_module, "_default_llm_factory", fake_default)
    c = client_for([clean_app])  # no custom factory: the production path
    c.patch("/api/v1/llm", json={"enabled": True}, headers=WRITE)
    assert c.post("/scans", json={"path": str(clean_app), "llm": True}).status_code == 200
    c.patch("/api/v1/llm", json={"api_key": KEY}, headers=WRITE)
    assert c.post("/scans", json={"path": str(clean_app), "llm": True}).status_code == 200
    c.patch("/api/v1/llm", json={"api_key": None}, headers=WRITE)
    assert c.post("/scans", json={"path": str(clean_app), "llm": True}).status_code == 200
    assert seen == [None, KEY, None]  # read at scan time, not frozen at startup


@pytest.mark.parametrize("bad", ["short", "has space in the middle of key", "x" * 600, "ключ-кириллицей-1234567890"])
def test_invalid_key_rejected_without_echo(clean_app: Path, bad: str, isolated_user_state: Path) -> None:
    res = client_for([clean_app]).patch("/api/v1/llm", json={"api_key": bad}, headers=WRITE)
    assert res.status_code == 422 and bad not in res.text
    assert state(isolated_user_state)["llm"]["api_key"] is None


def test_unknown_fields_rejected(clean_app: Path) -> None:
    res = client_for([clean_app]).patch("/api/v1/llm", json={"enabled": True, "model": "x"}, headers=WRITE)
    assert res.status_code == 422


def test_tampered_key_in_state_is_ignored(clean_app: Path, isolated_user_state: Path) -> None:
    (isolated_user_state / "state.json").write_text(json.dumps({"llm": {"enabled": "yes", "api_key": "a b"}}), encoding="utf-8")
    body = client_for([clean_app]).get("/api/v1/llm").json()
    assert body["enabled"] is False and body["has_api_key"] is False


# --------------------------------------------------------------------------- #
# Guards
# --------------------------------------------------------------------------- #
def test_ui_disabled_refuses_and_ignores_user_state(clean_app: Path, isolated_user_state: Path) -> None:
    (isolated_user_state / "state.json").write_text(json.dumps({"llm": {"enabled": True}}), encoding="utf-8")
    c = client_for([clean_app], ui_enabled=False)
    assert c.patch("/api/v1/llm", json={"enabled": True}, headers=WRITE).status_code == 403
    assert c.get("/api/v1/llm").status_code == 403
    assert c.get("/health").json()["llm_available"] is False  # only ARGUS_API_ENABLE_LLM counts
    assert c.post("/scans", json={"path": str(clean_app), "llm": True}).status_code == 403


@pytest.mark.parametrize("client_host", ["192.168.1.20", "testclient"])
def test_non_local_clients_refused(clean_app: Path, client_host: str, isolated_user_state: Path) -> None:
    c = client_for([clean_app], client=(client_host, 40000))
    assert c.patch("/api/v1/llm", json={"enabled": True, "api_key": KEY}, headers=WRITE).status_code == 403
    assert c.get("/api/v1/llm").status_code == 403
    assert state(isolated_user_state)["llm"] == {"enabled": None, "api_key": None, "updated_at": None}


def test_missing_client_header_or_foreign_origin_refused(clean_app: Path, isolated_user_state: Path) -> None:
    c = client_for([clean_app])
    assert c.patch("/api/v1/llm", json={"enabled": True}).status_code == 403
    res = c.patch("/api/v1/llm", json={"enabled": True}, headers={**WRITE, "Origin": "https://evil.example"})
    assert res.status_code == 403
    assert state(isolated_user_state)["llm"]["enabled"] is None


def test_llm_endpoints_hidden_from_openapi(clean_app: Path) -> None:
    assert set(client_for([clean_app]).get("/openapi.json").json()["paths"]) == {"/health", "/scans"}
