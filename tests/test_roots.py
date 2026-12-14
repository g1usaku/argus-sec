"""Per-user allowed roots, live folder browsing and their guards.

Every test runs with its own empty ``ARGUS_STATE_DIR`` (autouse fixture in
conftest.py) and, where it matters, a monkeypatched ``Path.home()``, so the
real profile of whoever runs the suite is never read or written.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("fastapi.testclient")

from fastapi.testclient import TestClient  # noqa: E402

from argus.api import ApiSettings, create_app  # noqa: E402
from argus.api.browse import MAX_BROWSE_ENTRIES  # noqa: E402
from argus.api.paths import ApiError, resolve_target  # noqa: E402
from argus.api.roots_manager import RootsManager, default_state_dir, system_entry_points  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
LOCAL = ("127.0.0.1", 50000)
WRITE_HEADERS = {"X-Argus-Client": "panel"}


@pytest.fixture
def fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    for name in ("Desktop", "Downloads", "Documents"):
        (home / name).mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "no-xdg"))
    return home


@pytest.fixture
def server_root(tmp_path: Path) -> Path:
    root = tmp_path / "server_root"
    root.mkdir()
    return root


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    """A folder the server does NOT allow until the user grants it."""
    ws = tmp_path / "workspace"
    (ws / "projects" / "my-app" / "src").mkdir(parents=True)
    (ws / "projects" / "my-app" / ".env").write_text("DEBUG=true\n", encoding="utf-8")
    (ws / "projects" / "other").mkdir()
    return ws


def client_for(roots: list[Path], *, client: tuple[str, int] = LOCAL, **kwargs) -> TestClient:
    app = create_app(ApiSettings(allowed_roots=roots, **kwargs))
    return TestClient(app, base_url="http://127.0.0.1", client=client, raise_server_exceptions=False)


# --------------------------------------------------------------------------- #
# State isolation
# --------------------------------------------------------------------------- #
def test_state_dir_defaults_to_home(monkeypatch: pytest.MonkeyPatch, fake_home: Path) -> None:
    monkeypatch.delenv("ARGUS_STATE_DIR", raising=False)
    assert default_state_dir() == fake_home / ".argus"
    manager = RootsManager()
    assert manager.state_file == fake_home / ".argus" / "state.json"


def test_state_dir_env_override(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ARGUS_STATE_DIR", str(tmp_path / "custom"))
    assert RootsManager().state_file == tmp_path / "custom" / "state.json"


def test_clean_start_creates_empty_private_state(isolated_user_state: Path) -> None:
    manager = RootsManager([])
    assert not manager.state_file.exists()
    assert manager.list_roots() == [] and manager.effective_roots() == []
    assert manager.ensure_initialized()
    data = json.loads(manager.state_file.read_text(encoding="utf-8"))
    assert data == {
        "version": 1,
        "allowed_roots": [],
        "ui": {"last_browse_path": None, "show_hidden": False},
        "llm": {"enabled": None, "has_secret": False, "secret_backend": None, "key_hint": None,
                "legacy_key_dropped": False, "updated_at": None},
    }
    if os.name != "nt":
        assert (manager.state_file.stat().st_mode & 0o777) == 0o600


def test_app_start_creates_state_in_user_dir_not_repo(isolated_user_state: Path, server_root: Path) -> None:
    client_for([server_root])
    state = isolated_user_state / "state.json"
    assert state.is_file()
    assert not state.resolve().is_relative_to(REPO_ROOT)
    assert not (REPO_ROOT / ".argus").exists() and not (REPO_ROOT / "state.json").exists()


def test_roots_persist_across_manager_instances(isolated_user_state: Path, workspace: Path) -> None:
    first = RootsManager([])
    first.add_root(str(workspace))
    first.update_ui_settings({"show_hidden": True, "last_browse_path": str(workspace)})
    second = RootsManager([])
    assert second.effective_roots() == [workspace.resolve()]
    assert second.ui_settings() == {"show_hidden": True, "last_browse_path": str(workspace)}
    raw = json.loads((isolated_user_state / "state.json").read_text(encoding="utf-8"))
    assert raw["allowed_roots"][0]["path"] == str(workspace.resolve())
    assert raw["allowed_roots"][0]["added_at"].endswith("Z")


def test_two_users_do_not_share_state(tmp_path: Path, workspace: Path) -> None:
    alice = RootsManager([], tmp_path / "alice" / ".argus")
    bob = RootsManager([], tmp_path / "bob" / ".argus")
    alice.add_root(str(workspace))
    assert bob.list_roots() == [] and bob.effective_roots() == []


def test_add_root_is_idempotent_and_atomic(isolated_user_state: Path, workspace: Path) -> None:
    manager = RootsManager([])
    manager.add_root(str(workspace))
    manager.add_root(str(workspace / "projects" / ".."))
    assert [e.path for e in manager.list_roots()] == [str(workspace.resolve())]
    leftovers = [p.name for p in isolated_user_state.iterdir() if p.name != "state.json"]
    assert leftovers == []  # no temporary files left behind


def test_missing_saved_path_is_marked_unavailable(isolated_user_state: Path, tmp_path: Path) -> None:
    gone = tmp_path / "gone"
    gone.mkdir()
    manager = RootsManager([])
    manager.add_root(str(gone))
    gone.rmdir()
    entries = RootsManager([]).list_roots()
    assert len(entries) == 1 and entries[0].available is False
    assert RootsManager([]).effective_roots() == []


@pytest.mark.parametrize("content", ["{not json", '"a string"', '{"allowed_roots": 5}', "[]"])
def test_corrupt_state_does_not_crash(isolated_user_state: Path, server_root: Path, content: str) -> None:
    (isolated_user_state / "state.json").write_text(content, encoding="utf-8")
    c = client_for([server_root])
    res = c.get("/api/v1/roots")
    assert res.status_code == 200
    assert [r["path"] for r in res.json()["roots"]] == [str(server_root.resolve())]


def test_state_tolerates_foreign_entries(isolated_user_state: Path, workspace: Path) -> None:
    (isolated_user_state / "state.json").write_text(json.dumps({
        "allowed_roots": [str(workspace), {"path": 3}, {"path": ""}, {"nope": 1}, {"path": str(workspace)}],
        "ui": {"show_hidden": "yes", "evil": "x"},
    }), encoding="utf-8")
    manager = RootsManager([])
    assert manager.effective_roots() == [workspace.resolve()]
    assert manager.ui_settings() == {"last_browse_path": None, "show_hidden": False}


def test_gitignore_excludes_user_state() -> None:
    lines = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for pattern in (".argus/", "*allowed_roots*.json", "state.json"):
        assert pattern in lines
    tracked = subprocess.run(["git", "ls-files"], cwd=REPO_ROOT, capture_output=True, text=True)
    if tracked.returncode == 0:
        assert not any(p.endswith("state.json") or p.startswith(".argus/") for p in tracked.stdout.splitlines())


# --------------------------------------------------------------------------- #
# Suggestions
# --------------------------------------------------------------------------- #
def test_system_entry_points_include_home_folders(fake_home: Path) -> None:
    kinds = {kind: path for kind, _, path in system_entry_points()}
    assert kinds["home"] == fake_home and kinds["desktop"] == fake_home / "Desktop"
    assert kinds["downloads"] == fake_home / "Downloads" and kinds["documents"] == fake_home / "Documents"
    assert any(kind == "drive" for kind, _, _ in system_entry_points())


def test_suggestions_endpoint_marks_granted(fake_home: Path, server_root: Path) -> None:
    c = client_for([server_root])
    body = c.get("/api/v1/roots/suggestions").json()
    by_kind = {s["kind"]: s for s in body["suggestions"] if s["kind"] != "drive"}
    assert set(by_kind) == {"home", "desktop", "downloads", "documents"}
    assert by_kind["desktop"]["label"] == "Рабочий стол" and by_kind["desktop"]["granted"] is False
    assert c.post("/api/v1/roots", json={"path": str(fake_home)}, headers=WRITE_HEADERS).status_code == 201
    body = c.get("/api/v1/roots/suggestions").json()
    assert all(s["granted"] for s in body["suggestions"] if s["kind"] != "drive")


def test_xdg_localized_desktop(fake_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    if not sys.platform.startswith("linux"):
        pytest.skip("XDG user dirs are Linux-only")
    localized = fake_home / "Рабочий стол"
    localized.mkdir()
    config = tmp_path / "xdg"
    config.mkdir()
    (config / "user-dirs.dirs").write_text('XDG_DESKTOP_DIR="$HOME/Рабочий стол"\n', encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))
    kinds = {kind: path for kind, _, path in system_entry_points()}
    assert kinds["desktop"] == localized


# --------------------------------------------------------------------------- #
# Roots API + scanning without restart
# --------------------------------------------------------------------------- #
def test_granted_root_is_scannable_immediately(server_root: Path, workspace: Path, isolated_user_state: Path) -> None:
    c = client_for([server_root])
    project = workspace / "projects" / "my-app"
    assert c.post("/scans", json={"path": str(project)}).status_code == 403

    res = c.post("/api/v1/roots", json={"path": str(workspace)}, headers=WRITE_HEADERS)
    assert res.status_code == 201
    body = res.json()
    assert body["root"] == {**body["root"], "path": str(workspace.resolve()), "source": "user", "available": True}
    assert body["needs_setup"] is False and body["state_file"] == str(isolated_user_state / "state.json")

    scan = c.post("/scans", json={"path": str(project)})  # same app instance, no restart
    assert scan.status_code == 200 and scan.json()["summary"]["findings_total"] >= 1
    assert str(workspace) in (isolated_user_state / "state.json").read_text(encoding="utf-8")


def test_roots_listing_and_removal(server_root: Path, workspace: Path) -> None:
    c = client_for([server_root])
    first = c.get("/api/v1/roots").json()
    assert first["needs_setup"] is True
    assert first["roots"] == [{"path": str(server_root.resolve()), "name": "server_root", "source": "server",
                               "available": True, "removable": False, "added_at": None}]
    c.post("/api/v1/roots", json={"path": str(workspace)}, headers=WRITE_HEADERS)
    assert [r["source"] for r in c.get("/api/v1/roots").json()["roots"]] == ["server", "user"]

    res = c.delete("/api/v1/roots", params={"path": str(workspace)}, headers=WRITE_HEADERS)
    assert res.status_code == 200 and res.json()["needs_setup"] is True
    assert c.post("/scans", json={"path": str(workspace)}).status_code == 403  # revoked immediately
    assert c.delete("/api/v1/roots", params={"path": str(workspace)}, headers=WRITE_HEADERS).status_code == 404
    server = c.delete("/api/v1/roots", params={"path": str(server_root)}, headers=WRITE_HEADERS)
    assert server.status_code == 409


@pytest.mark.parametrize(
    ("make_path", "status"),
    [
        (lambda tmp: str(tmp / "missing"), 404),
        (lambda tmp: "relative/dir", 400),
        (lambda tmp: str(tmp / "file.txt"), 400),
    ],
)
def test_add_root_rejects_bad_paths(server_root: Path, tmp_path: Path, make_path, status: int) -> None:
    (tmp_path / "file.txt").write_text("x", encoding="utf-8")
    res = client_for([server_root]).post("/api/v1/roots", json={"path": make_path(tmp_path)}, headers=WRITE_HEADERS)
    assert res.status_code == status


@pytest.mark.parametrize("payload", [{}, {"path": ""}, {"path": "a\x00b"}, {"path": "/x", "extra": 1}, {"path": "x" * 5000}])
def test_add_root_validation(server_root: Path, payload: dict) -> None:
    res = client_for([server_root]).post("/api/v1/roots", json=payload, headers=WRITE_HEADERS)
    assert res.status_code == 422 and '"input"' not in res.text


# --------------------------------------------------------------------------- #
# Guards: UI switch, loopback, same-origin
# --------------------------------------------------------------------------- #
def test_mutation_refused_when_ui_disabled(server_root: Path, workspace: Path, isolated_user_state: Path) -> None:
    c = client_for([server_root], ui_enabled=False)
    res = c.post("/api/v1/roots", json={"path": str(workspace)}, headers=WRITE_HEADERS)
    assert res.status_code == 403 and "ARGUS_API_ENABLE_UI" in res.json()["detail"]
    assert c.delete("/api/v1/roots", params={"path": str(workspace)}, headers=WRITE_HEADERS).status_code == 403
    for path in ("/api/v1/roots", "/api/v1/browse", "/api/v1/roots/suggestions", "/api/v1/settings"):
        assert c.get(path).status_code == 403
    assert c.post("/scans", json={"path": str(workspace)}).status_code == 403
    assert not (isolated_user_state / "state.json").exists()  # UI off: nothing written to the profile


@pytest.mark.parametrize("client_host", ["192.168.1.20", "10.0.0.5", "testclient"])
def test_mutation_refused_for_non_local_clients(server_root: Path, workspace: Path, client_host: str) -> None:
    c = client_for([server_root], client=(client_host, 40000))
    res = c.post("/api/v1/roots", json={"path": str(workspace)}, headers=WRITE_HEADERS)
    assert res.status_code == 403 and "this computer" in res.json()["detail"]
    for path in ("/api/v1/roots", f"/api/v1/browse?path={server_root}", "/api/v1/roots/suggestions"):
        res = c.get(path)
        assert res.status_code == 403 and str(server_root) not in res.text
    assert c.post("/scans", json={"path": str(workspace)}).status_code == 403


@pytest.mark.parametrize("client_host", ["127.0.0.1", "::1"])
def test_loopback_clients_may_mutate(server_root: Path, workspace: Path, client_host: str) -> None:
    c = client_for([server_root], client=(client_host, 40000))
    assert c.post("/api/v1/roots", json={"path": str(workspace)}, headers=WRITE_HEADERS).status_code == 201


def test_mutation_needs_panel_header(server_root: Path, workspace: Path) -> None:
    c = client_for([server_root])
    res = c.post("/api/v1/roots", json={"path": str(workspace)})
    assert res.status_code == 403 and "X-Argus-Client" in res.json()["detail"]
    assert c.put("/api/v1/settings", json={"show_hidden": True}).status_code == 403


@pytest.mark.parametrize("origin", ["https://evil.example", "http://127.0.0.1.evil.example:8000", "null"])
def test_mutation_refuses_foreign_origin(server_root: Path, workspace: Path, origin: str) -> None:
    c = client_for([server_root])
    res = c.post("/api/v1/roots", json={"path": str(workspace)}, headers={**WRITE_HEADERS, "Origin": origin})
    assert res.status_code == 403
    assert c.get("/api/v1/roots").json()["roots"][-1]["source"] == "server"


def test_mutation_accepts_same_origin(server_root: Path, workspace: Path) -> None:
    c = client_for([server_root])
    headers = {**WRITE_HEADERS, "Origin": "http://127.0.0.1:8000"}
    assert c.post("/api/v1/roots", json={"path": str(workspace)}, headers=headers).status_code == 201


def test_untrusted_host_cannot_reach_folder_api(server_root: Path, workspace: Path) -> None:
    c = client_for([server_root])
    res = c.post("/api/v1/roots", json={"path": str(workspace)}, headers={**WRITE_HEADERS, "host": "evil.example"})
    assert res.status_code == 400


def test_folder_api_hidden_from_openapi(server_root: Path) -> None:
    assert set(client_for([server_root]).get("/openapi.json").json()["paths"]) == {"/health", "/scans"}


# --------------------------------------------------------------------------- #
# Live browsing
# --------------------------------------------------------------------------- #
def test_browse_without_path_lists_roots(server_root: Path, workspace: Path) -> None:
    c = client_for([server_root])
    body = c.get("/api/v1/browse").json()
    assert body["current_path"] is None and [e["path"] for e in body["entries"]] == [str(server_root.resolve())]
    c.post("/api/v1/roots", json={"path": str(workspace)}, headers=WRITE_HEADERS)
    paths = [e["path"] for e in c.get("/api/v1/browse").json()["entries"]]
    assert paths == [str(server_root.resolve()), str(workspace.resolve())]


def test_browse_lists_sorted_subfolders(server_root: Path, workspace: Path) -> None:
    c = client_for([server_root])
    c.post("/api/v1/roots", json={"path": str(workspace)}, headers=WRITE_HEADERS)
    (workspace / "projects" / "Beta").mkdir()
    (workspace / "projects" / "alpha").mkdir()
    (workspace / "projects" / ".hidden").mkdir()
    (workspace / "projects" / "notes.txt").write_text("x", encoding="utf-8")
    body = c.get("/api/v1/browse", params={"path": str(workspace / "projects")}).json()
    resolved = workspace.resolve()
    assert body["current_path"] == str(resolved / "projects")
    assert body["parent_path"] == str(resolved)
    assert body["root_path"] == str(resolved)
    assert [e["name"] for e in body["entries"]] == ["alpha", "Beta", "my-app", "other"]
    assert all(set(e) == {"name", "path", "modified_at"} and e["modified_at"].endswith("Z") for e in body["entries"])
    assert [c["name"] for c in body["breadcrumbs"]] == ["workspace", "projects"]
    hidden = c.get("/api/v1/browse", params={"path": str(workspace / "projects"), "show_hidden": True}).json()
    assert ".hidden" in [e["name"] for e in hidden["entries"]]


def test_browse_root_has_no_parent(server_root: Path) -> None:
    body = client_for([server_root]).get("/api/v1/browse", params={"path": str(server_root)}).json()
    assert body["parent_path"] is None and body["entries"] == []


def test_new_folder_appears_without_restart(server_root: Path) -> None:
    c = client_for([server_root])  # app created first
    assert c.get("/api/v1/browse", params={"path": str(server_root)}).json()["entries"] == []
    (server_root / "downloaded-project").mkdir()  # created while the server runs
    names = [e["name"] for e in c.get("/api/v1/browse", params={"path": str(server_root)}).json()["entries"]]
    assert names == ["downloaded-project"]
    (server_root / "downloaded-project").rmdir()
    assert c.get("/api/v1/browse", params={"path": str(server_root)}).json()["entries"] == []


def test_new_root_folder_appears_in_browse_after_grant(server_root: Path, tmp_path: Path) -> None:
    c = client_for([server_root])
    later = tmp_path / "created_later"
    later.mkdir()
    (later / "fresh").mkdir()
    c.post("/api/v1/roots", json={"path": str(later)}, headers=WRITE_HEADERS)
    body = c.get("/api/v1/browse", params={"path": str(later)}).json()
    assert [e["name"] for e in body["entries"]] == ["fresh"]


@pytest.mark.parametrize(
    "make_path",
    [
        lambda root, tmp: str(tmp),
        lambda root, tmp: str(root / ".." ),
        lambda root, tmp: str(root / ".." / ".." / ".."),
        lambda root, tmp: "/",
        lambda root, tmp: str(tmp / "workspace"),
        lambda root, tmp: str(tmp / "does-not-exist-outside"),
    ],
)
def test_browse_outside_roots_is_403(server_root: Path, tmp_path: Path, workspace: Path, make_path) -> None:
    res = client_for([server_root]).get("/api/v1/browse", params={"path": make_path(server_root, tmp_path)})
    assert res.status_code == 403
    assert "workspace" not in res.text


def test_browse_missing_inside_root_is_404(server_root: Path) -> None:
    res = client_for([server_root]).get("/api/v1/browse", params={"path": str(server_root / "nope")})
    assert res.status_code == 404


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unsupported")
def test_browse_hides_and_blocks_symlink_escapes(server_root: Path, workspace: Path) -> None:
    try:
        (server_root / "escape").symlink_to(workspace, target_is_directory=True)
        (server_root / "inside").mkdir()
        (server_root / "inside-link").symlink_to(server_root / "inside", target_is_directory=True)
    except OSError:
        pytest.skip("cannot create symlinks")
    c = client_for([server_root])
    names = [e["name"] for e in c.get("/api/v1/browse", params={"path": str(server_root)}).json()["entries"]]
    assert names == ["inside", "inside-link"]
    assert c.get("/api/v1/browse", params={"path": str(server_root / "escape")}).status_code == 403
    assert c.post("/scans", json={"path": str(server_root / "escape")}).status_code == 403


def test_browse_is_capped(server_root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from argus.api import browse as browse_module

    monkeypatch.setattr(browse_module, "MAX_BROWSE_ENTRIES", 3)
    for i in range(5):
        (server_root / f"d{i}").mkdir()
    body = client_for([server_root]).get("/api/v1/browse", params={"path": str(server_root)}).json()
    assert len(body["entries"]) == 3 and body["truncated"] is True
    assert MAX_BROWSE_ENTRIES >= 1000


def test_browse_query_validation(server_root: Path) -> None:
    res = client_for([server_root]).get("/api/v1/browse", params={"path": "x" * 5000})
    assert res.status_code == 422


def test_shared_validation_rejects_traversal_before_existence(server_root: Path, tmp_path: Path) -> None:
    with pytest.raises(ApiError) as exc:
        resolve_target(str(server_root / ".." / "missing-elsewhere"), [server_root])
    assert exc.value.status_code == 403  # no existence oracle outside the roots


def test_panel_config_reflects_new_roots(server_root: Path, workspace: Path) -> None:
    c = client_for([server_root])
    c.post("/api/v1/roots", json={"path": str(workspace)}, headers=WRITE_HEADERS)
    assert c.get("/ui/config").json()["allowed_roots"] == [str(server_root.resolve()), str(workspace.resolve())]


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #
def test_settings_roundtrip(server_root: Path, isolated_user_state: Path) -> None:
    c = client_for([server_root])
    assert c.get("/api/v1/settings").json() == {"settings": {"last_browse_path": None, "show_hidden": False}}
    res = c.put("/api/v1/settings", json={"last_browse_path": str(server_root), "show_hidden": True}, headers=WRITE_HEADERS)
    assert res.status_code == 200 and res.json()["settings"]["show_hidden"] is True
    assert client_for([server_root]).get("/api/v1/settings").json()["settings"]["last_browse_path"] == str(server_root)
    assert c.put("/api/v1/settings", json={"theme": "x"}, headers=WRITE_HEADERS).status_code == 422


def test_settings_drive_hidden_default(server_root: Path) -> None:
    (server_root / ".cache").mkdir()
    c = client_for([server_root])
    assert c.get("/api/v1/browse", params={"path": str(server_root)}).json()["entries"] == []
    c.put("/api/v1/settings", json={"show_hidden": True}, headers=WRITE_HEADERS)
    assert [e["name"] for e in c.get("/api/v1/browse", params={"path": str(server_root)}).json()["entries"]] == [".cache"]


def test_llm_opt_in_unchanged_for_granted_roots(server_root: Path, workspace: Path) -> None:
    c = client_for([server_root])
    c.post("/api/v1/roots", json={"path": str(workspace)}, headers=WRITE_HEADERS)
    assert c.post("/scans", json={"path": str(workspace), "llm": True}).status_code == 403
