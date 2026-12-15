"""Web panel tests: static serving, security headers, loopback/Host guards,
the panel's API scenarios, JS unit tests (Node) and a browser run (Playwright).

The Node and browser parts are skipped when Node.js / Playwright is missing,
so the suite stays runnable on a bare Python setup.
"""

from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("fastapi.testclient")

from fastapi.testclient import TestClient  # noqa: E402

from argus.api import ApiSettings, create_app  # noqa: E402
from argus.web import normalize_host  # noqa: E402
from argus.web.routes import STATIC_DIR, load_assets  # noqa: E402
from argus.web.security import is_loopback  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
JS_TESTS = Path(__file__).parent / "js"
LOCAL = ("127.0.0.1", 50000)
XSS_ENV = 'DEBUG=true # <img src=x onerror="window.__xss=1">\n'
XSS_YAML = "debug: true  # <script>window.__xss=2</script>\n"


def make_client(roots: list[Path], *, client: tuple[str, int] = LOCAL, host: str = "127.0.0.1", **kwargs) -> TestClient:
    app = create_app(ApiSettings(allowed_roots=roots, **kwargs))
    return TestClient(app, base_url=f"http://{host}", client=client, raise_server_exceptions=False)


@pytest.fixture
def xss_app(tmp_path: Path) -> Path:
    target = tmp_path / "xss_app"
    target.mkdir()
    (target / ".env").write_text(XSS_ENV, encoding="utf-8")
    (target / "app.yaml").write_text(XSS_YAML, encoding="utf-8")
    return target


@pytest.fixture
def roots(tmp_path: Path, clean_app: Path) -> list[Path]:
    return [tmp_path, clean_app]


# --------------------------------------------------------------------------- #
# Serving
# --------------------------------------------------------------------------- #
def test_root_redirects_to_panel(roots: list[Path]) -> None:
    res = make_client(roots).get("/", follow_redirects=False)
    assert res.status_code == 307 and res.headers["location"] == "/ui/"
    assert make_client(roots).get("/ui", follow_redirects=False).headers["location"] == "/ui/"


def test_index_is_served_with_security_headers(roots: list[Path]) -> None:
    res = make_client(roots).get("/ui/")
    assert res.status_code == 200
    assert res.headers["content-type"].startswith("text/html")
    assert "ARGUS" in res.text and 'id="scan-form"' in res.text
    csp = res.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["referrer-policy"] == "no-referrer"
    assert res.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    ("name", "media"),
    [("panel.css", "text/css"), ("js/app.js", "text/javascript"), ("js/api.js", "text/javascript")],
)
def test_assets_are_served(roots: list[Path], name: str, media: str) -> None:
    res = make_client(roots).get(f"/ui/assets/{name}")
    assert res.status_code == 200 and res.headers["content-type"].startswith(media)
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.content == (STATIC_DIR / name).read_bytes()


@pytest.mark.parametrize(
    "name",
    ["missing.js", "../routes.py", "..%2froutes.py", "%2e%2e/%2e%2e/api.py", "js/../../routes.py",
     "/etc/passwd", "index.html", "js", ""],
)
def test_unknown_or_traversal_assets_are_404(roots: list[Path], name: str) -> None:
    res = make_client(roots).get(f"/ui/assets/{name}")
    assert res.status_code == 404
    assert "import " not in res.text and "root:" not in res.text


def test_asset_whitelist_ignores_symlinks_and_unknown_types(tmp_path: Path) -> None:
    static = tmp_path / "static"
    static.mkdir()
    (static / "index.html").write_text("<!DOCTYPE html>", encoding="utf-8")
    (static / "notes.txt").write_text("x", encoding="utf-8")
    secret = tmp_path / "secret.js"
    secret.write_text("x", encoding="utf-8")
    try:
        (static / "link.js").symlink_to(secret)
    except OSError:
        pass
    assert set(load_assets(static)) == {"index.html"}


def test_missing_index_fails_at_startup(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError):
        load_assets(tmp_path)


def test_panel_config_lists_allowed_roots(roots: list[Path]) -> None:
    body = make_client(roots, llm_enabled=True).get("/ui/config").json()
    assert body["allowed_roots"] == [str(r.resolve()) for r in roots]
    assert body["llm_available"] is True and body["max_path_chars"] == 4096


def test_panel_routes_are_hidden_from_openapi(roots: list[Path]) -> None:
    paths = make_client(roots).get("/openapi.json").json()["paths"]
    assert set(paths) == {"/health", "/scans"}


def test_panel_can_be_disabled(roots: list[Path]) -> None:
    c = make_client(roots, ui_enabled=False)
    assert c.get("/ui/").status_code == 404
    assert c.get("/", follow_redirects=False).status_code == 404
    assert c.get("/health").status_code == 200


# --------------------------------------------------------------------------- #
# Local-only access
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("path", ["/ui/", "/ui/config", "/ui/assets/js/app.js"])
@pytest.mark.parametrize("client_host", ["192.168.1.20", "10.0.0.5", "testclient"])
def test_panel_refuses_non_loopback_clients(roots: list[Path], path: str, client_host: str) -> None:
    res = make_client(roots, client=(client_host, 40000)).get(path)
    assert res.status_code == 403
    assert "allowed_roots" not in res.text and str(roots[0]) not in res.text


@pytest.mark.parametrize("client_host", ["127.0.0.1", "127.0.0.2", "::1"])
def test_panel_accepts_loopback_clients(roots: list[Path], client_host: str) -> None:
    assert make_client(roots, client=(client_host, 40000)).get("/ui/").status_code == 200


@pytest.mark.parametrize("bad_host", ["evil.example", "127.0.0.1.evil.example", "localhost.evil", "10.0.0.1:8000"])
@pytest.mark.parametrize("path", ["/health", "/ui/"])
def test_untrusted_host_header_is_rejected(roots: list[Path], bad_host: str, path: str) -> None:
    """DNS rebinding: evil.example resolving to 127.0.0.1 must not reach the API."""
    res = make_client(roots).get(path, headers={"host": bad_host})
    assert res.status_code == 400 and res.json() == {"detail": "invalid host header"}


def test_untrusted_host_cannot_start_scans(roots: list[Path], clean_app: Path) -> None:
    res = make_client(roots).post("/scans", json={"path": str(clean_app)}, headers={"host": "evil.example"})
    assert res.status_code == 400


@pytest.mark.parametrize("good_host", ["localhost:8000", "LOCALHOST", "127.0.0.1:9", "[::1]:8000", "localhost."])
def test_trusted_host_variants(roots: list[Path], good_host: str) -> None:
    assert make_client(roots).get("/health", headers={"host": good_host}).status_code == 200


def test_trusted_hosts_wildcard_disables_check(roots: list[Path]) -> None:
    res = make_client(roots, trusted_hosts=("*",)).get("/health", headers={"host": "anything"})
    assert res.status_code == 200


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("LocalHost:8000", "localhost"), ("[::1]:8000", "::1"), ("[::1]", "::1"), ("::1", "::1"),
     ("127.0.0.1", "127.0.0.1"), ("", ""), ("[broken", "")],
)
def test_normalize_host(raw: str, expected: str) -> None:
    assert normalize_host(raw) == expected


def test_is_loopback() -> None:
    assert is_loopback("127.0.0.1") and is_loopback("::1")
    assert not is_loopback("10.1.1.1") and not is_loopback(None) and not is_loopback("localhost")


def test_settings_from_env_ui_and_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("ARGUS_API_ENABLE_UI", "ARGUS_API_TRUSTED_HOSTS", "ARGUS_API_HOST"):
        monkeypatch.delenv(name, raising=False)
    s = ApiSettings.from_env()
    assert s.ui_enabled is True and s.trusted_hosts == ("127.0.0.1", "localhost", "::1")

    monkeypatch.setenv("ARGUS_API_ENABLE_UI", "0")
    monkeypatch.setenv("ARGUS_API_HOST", "192.168.1.5")
    monkeypatch.setenv("ARGUS_API_TRUSTED_HOSTS", "argus.local, localhost")
    s = ApiSettings.from_env()
    assert s.ui_enabled is False
    assert s.trusted_hosts == ("127.0.0.1", "localhost", "::1", "192.168.1.5", "argus.local")

    monkeypatch.setenv("ARGUS_API_HOST", "0.0.0.0")
    assert "0.0.0.0" not in ApiSettings.from_env().trusted_hosts


# --------------------------------------------------------------------------- #
# The panel's API scenarios (same requests the browser sends)
# --------------------------------------------------------------------------- #
def panel_request(path: Path | str, llm: bool = False) -> dict[str, object]:
    return {"path": str(path), "format": "both", "llm": llm}


def test_panel_scan_returns_summary_report_and_markdown(
    tmp_path: Path, vulnerable_app: Path, vulnerable_raw_secrets: tuple[str, ...]
) -> None:
    res = make_client([tmp_path]).post("/scans", json=panel_request(vulnerable_app))
    assert res.status_code == 200
    body = res.json()
    # "warnings" is additive: present because the fixture has a file over max_file_bytes.
    assert set(body) == {"summary", "report", "markdown", "warnings"}
    assert [w["code"] for w in body["warnings"]] == ["file_too_large"]
    summary, report = body["summary"], body["report"]
    assert summary["findings_total"] == len(report["findings"]) == 14
    assert set(summary["findings_by_severity"]) == {"critical", "high", "medium", "low", "info"}
    assert set(summary["findings_by_category"]) == {"secret", "config", "logic"}
    assert summary["files_skipped"] == len(report["skipped_files"])
    for finding in report["findings"]:  # every field a finding card reads
        assert {"severity", "category", "title", "file_path", "line_start", "line_end",
                "snippet", "verified", "recommendation", "rule_id"} <= set(finding)
        assert not finding["file_path"].startswith("/")
    secrets = [f for f in report["findings"] if f["category"] == "secret"]
    assert secrets and all("*" in f["masked_secret"] for f in secrets)
    for raw in vulnerable_raw_secrets:
        assert raw not in res.text
    assert str(tmp_path) not in res.text


def test_panel_scan_outside_roots_is_403(clean_app: Path, tmp_path: Path) -> None:
    res = make_client([clean_app]).post("/scans", json=panel_request(tmp_path))
    assert res.status_code == 403


def test_panel_llm_request_needs_server_opt_in(roots: list[Path], clean_app: Path) -> None:
    c = make_client(roots)
    assert c.get("/health").json()["llm_available"] is False
    assert c.post("/scans", json=panel_request(clean_app, llm=True)).status_code == 403


def test_panel_cannot_widen_allowed_roots(clean_app: Path, tmp_path: Path) -> None:
    c = make_client([clean_app])
    assert c.get("/ui/config").json()["allowed_roots"] == [str(clean_app.resolve())]
    for payload in ({**panel_request(tmp_path), "allowed_roots": [str(tmp_path)]},
                    {**panel_request(tmp_path), "limits": {"max_files": 10**6}}):
        assert c.post("/scans", json=payload).status_code in (403, 422)


def test_xss_snippets_are_returned_as_plain_data(tmp_path: Path, xss_app: Path) -> None:
    """The API returns the snippet verbatim inside JSON; escaping is the panel's job (see browser test)."""
    res = make_client([tmp_path]).post("/scans", json=panel_request(xss_app))
    assert res.status_code == 200 and res.headers["content-type"].startswith("application/json")
    snippets = [f["snippet"] for f in res.json()["report"]["findings"]]
    assert any("<img src=x" in s for s in snippets) and any("<script>" in s for s in snippets)


# --------------------------------------------------------------------------- #
# Static code checks (XSS and CSP hygiene)
# --------------------------------------------------------------------------- #
JS_FILES = sorted((STATIC_DIR / "js").glob("*.js"))
FORBIDDEN_JS = re.compile(
    r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function|"
    r"setAttribute\(\s*['\"]on|\.on[a-z]+\s*=|fetch\(\s*['\"`]https?:"
)
COMMENT_LINE = re.compile(r"^\s*(?://|\*|/\*).*$", re.MULTILINE)


@pytest.mark.parametrize("path", JS_FILES, ids=lambda p: p.name)
def test_js_never_injects_html(path: Path) -> None:
    code = COMMENT_LINE.sub("", path.read_text(encoding="utf-8"))
    assert not FORBIDDEN_JS.search(code), FORBIDDEN_JS.search(code)


def test_index_has_no_inline_code() -> None:
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    for tag in re.findall(r"<script\b[^>]*>", html):
        assert 'src="/ui/assets/' in tag  # no inline scripts (blocked by CSP anyway)
    assert not re.search(r"\son[a-z]+\s*=", html)  # no inline handlers
    assert " style=" not in html and "<style" not in html
    assert "http://" not in html and "https://" not in html  # no third-party resources


def test_every_referenced_asset_is_served(roots: list[Path]) -> None:
    c = make_client(roots)
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    refs = set(re.findall(r'(?:src|href)="/ui/assets/([^"]+)"', html))
    for path in JS_FILES:
        refs |= {f"js/{m}" for m in re.findall(r'from "\./([\w.-]+\.js)"', path.read_text(encoding="utf-8"))}
    assert {"panel.css", "js/app.js", "js/api.js", "js/dom.js"} <= refs
    for ref in refs:
        assert c.get(f"/ui/assets/{ref}").status_code == 200, ref


# --------------------------------------------------------------------------- #
# Node.js unit tests and a real browser run
# --------------------------------------------------------------------------- #
NODE = shutil.which("node")


@pytest.mark.skipif(NODE is None, reason="Node.js is not installed")
def test_js_unit_tests() -> None:
    proc = subprocess.run(
        [NODE, "--test", str(JS_TESTS / "panel.test.mjs"), str(JS_TESTS / "agents.test.mjs"), str(JS_TESTS / "i18n.test.mjs")],
        cwd=REPO_ROOT, capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def _has_playwright() -> bool:
    if NODE is None:
        return False
    probe = subprocess.run([NODE, "-e", "require('playwright')"], capture_output=True, timeout=30)
    return probe.returncode == 0


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def live_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    uvicorn = pytest.importorskip("uvicorn")
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ARGUS_API_ENABLE_LLM"):
        monkeypatch.delenv(name, raising=False)
    from fakes import FakeKeyring

    from argus.api import secret_store

    ring = FakeKeyring()  # stands in for Credential Manager / Keychain in the browser run
    monkeypatch.setattr(secret_store, "_load_keyring", lambda: ring)
    port = _free_port()
    app = create_app(ApiSettings(allowed_roots=[tmp_path / "allowed"]))
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    assert server.started, "uvicorn did not start"
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(10)


@pytest.mark.browser
def test_panel_in_browser(
    tmp_path: Path, live_server: str, vulnerable_raw_secrets: tuple[str, ...], request: pytest.FixtureRequest,
    isolated_user_state: Path,
) -> None:
    if not _has_playwright():
        pytest.skip("Node.js Playwright is not available")
    allowed = tmp_path / "allowed"
    allowed.mkdir(exist_ok=True)
    xss = allowed / "xss_app"
    xss.mkdir()
    (xss / ".env").write_text(XSS_ENV, encoding="utf-8")
    (xss / "app.yaml").write_text(XSS_YAML, encoding="utf-8")
    vulnerable = allowed / "vulnerable_app"
    shutil.copytree(REPO_ROOT / "tests" / "fixtures" / "vulnerable_app", vulnerable, symlinks=True)
    outside = tmp_path / "outside"
    outside.mkdir()

    args = [NODE, str(JS_TESTS / "panel_e2e.cjs"), live_server, str(xss), str(vulnerable), str(outside)]
    screenshot = request.config.getoption("--panel-screenshot", default=None)
    if screenshot:
        args.append(screenshot)
    proc = subprocess.run(args, capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)

    # EN / RU switch: English by default, live switch, remembered in localStorage.
    assert out["defaultLang"] == "en" and out["statusTextEn"] == "Server is up" and out["scanTitleEn"] == "Run a scan"
    assert out["storedLangBefore"] is None
    assert out["langRu"] == "ru" and out["storedLang"] == "ru" and out["ruPressed"] == "true"
    assert out["scanTitleRu"] == "Запуск проверки" and out["titleRu"] == "ARGUS — локальная панель"
    assert out["placeholderRu"] == "например, settings.py или debug"
    en = out["en"]
    assert en["noReload"] is True and en["cards"] == 14 and en["pathKept"].endswith("vulnerable_app")
    assert en["message"] == "Done: 14 findings." and en["meta"].startswith("Target: ")
    assert en["totalLabel"] == "Total" and en["chips"] == ["Critical", "High", "Medium", "Low", "Info"]
    assert en["count"] == "Showing 14 of 14." and en["verified"].startswith("Verified: ")
    assert en["runButton"] == "Run scan" and en["llmHeader"] == "LLM: off"
    assert en["footer"].startswith("The panel works locally only")
    assert out["messageBackRu"] == "Готово: найдено 14."
    assert out["langAfterReload"] == "ru"
    assert out["statusText"] == "Сервер доступен" and out["version"].startswith("версия")
    # LLM is off by default but switchable from the panel (no restart, no env var).
    assert out["llmDisabled"] is False and out["llmChecked"] is False
    assert out["llmHeaderBefore"] == "LLM: выключен" and out["llmKeyBlockVisible"] is True
    assert out["llmWarningVisible"] is True and "ключ API не найден" in out["llmHintOn"]
    assert "сохранён" in out["llmKeyStatus"] and "wxyz" in out["llmKeyStatus"]
    assert out["llmKeyBlockAfterSave"] is False and out["llmPageHasKey"] is False
    assert out["scanMessageAfterEnter"] == out["emptyMessage"]  # Enter in the key field did not scan
    assert out["llmCheckedAfterReload"] is True and out["llmHeaderAfter"] == "LLM: выключен"
    assert "sk-ant-e2e" not in (isolated_user_state / "state.json").read_text(encoding="utf-8")
    assert out["roots"] == [str(allowed.resolve())]
    # XSS: payloads are shown as text, never executed or parsed.
    assert out["xssCards"] == 2 and out["totalCard"] == "2"
    assert any('<img src=x onerror="window.__xss=1">' in s for s in out["xssSnippets"])
    assert any("<script>window.__xss=2</script>" in s for s in out["xssSnippets"])
    assert out["injectedElements"] == 0 and out["xssFlag"] is None and out["dialogs"] == 0
    # Vulnerable fixture: cards, filters, masking, downloads.
    assert out["vulnCards"] == 14 and "14" in out["message"]
    assert out["afterCategoryFilter"] == 4  # secrets only
    assert 0 < out["afterSearch"] < 14
    for raw in vulnerable_raw_secrets:
        assert raw not in out["pageText"]
    assert str(tmp_path) not in out["pageText"].replace(str(allowed.resolve()), "")
    assert out["jsonName"] == "vulnerable_app.argus.json" and out["jsonFindings"] == 14
    assert out["mdName"] == "vulnerable_app.argus.md" and out["mdStart"] == "# ARGUS"
    # Errors.
    assert "ARGUS_API_ALLOWED_ROOTS" in out["forbiddenMessage"] and out["buttonEnabledAfterError"] is True
    assert "Укажите путь" in out["emptyMessage"]
    assert out["consoleErrorsBeforeForbidden"] == []


@pytest.mark.browser
def test_folder_explorer_in_browser(
    tmp_path: Path, live_server: str, isolated_user_state: Path, request: pytest.FixtureRequest
) -> None:
    """Grant access from the UI, browse, see folders created while the server runs, scan."""
    if not _has_playwright():
        pytest.skip("Node.js Playwright is not available")
    (tmp_path / "allowed").mkdir(exist_ok=True)
    workspace = tmp_path / "workspace"
    project = workspace / "projects" / "my-app"
    project.mkdir(parents=True)
    (project / ".env").write_text("DEBUG=true\n", encoding="utf-8")
    (workspace / "projects" / "old-tool").mkdir()

    args = [NODE, str(JS_TESTS / "explorer_e2e.cjs"), live_server, str(workspace.resolve())]
    screenshot = request.config.getoption("--panel-screenshot", default=None)
    if screenshot:
        args.append(str(Path(screenshot).with_name("explorer-" + Path(screenshot).name)))
    proc = subprocess.run(args, capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)

    assert out["bannerTitle"] == "Разрешить доступ к папкам компьютера"
    assert "Домашняя папка" in out["suggestionLabels"]
    assert out["stateFile"] == str(isolated_user_state / "state.json")
    assert "Доступ разрешён" in out["accessMessage"] and out["bannerHiddenAfterGrant"] is True
    assert out["rootSources"] == ["сервер", "вы"]
    assert out["rootSourcesEn"] == ["server", "you"] and out["workspaceRowsEn"] == out["workspaceRows"]
    assert out["explorerStatusEn"].startswith("1 folder")
    assert out["workspaceRows"] == ["projects"]
    assert out["crumbs"] == ["Все папки", "workspace", "projects"]
    assert out["projectRowsBefore"] == ["my-app", "old-tool"]
    assert out["rowsAfterFocus"] == ["my-app", "new-project", "old-tool"]
    assert out["rowsAfterRefresh"] == ["my-app", "new-project", "old-tool", "unzipped"]
    assert out["rowsFiltered"] == ["new-project"]
    assert out["scanPath"] == str(project.resolve()) and "Готово" in out["scanMessage"]
    assert out["rootLevelRows"] == ["allowed", "workspace"]
    assert out["bannerHiddenAfterReload"] is True
    assert out["consoleErrors"] == []
    state = json.loads((isolated_user_state / "state.json").read_text(encoding="utf-8"))
    assert [r["path"] for r in state["allowed_roots"]] == [str(workspace.resolve())]
