"""Routes that serve the web panel.

``/``                 -> redirect to ``/ui/``
``/ui/``              -> index.html
``/ui/config``        -> allowed roots (live list) and whether LLM mode is available
``/ui/assets/<file>`` -> CSS/JS from a whitelist built once at startup

Static files are read into memory when the app is created, so a request can
never reach the filesystem (no path traversal surface at all).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from argus.web.security import PANEL_HEADERS, is_loopback_request

STATIC_DIR = Path(__file__).parent / "static"
UI_PREFIX = "/ui"
INDEX_FILE = "index.html"

MEDIA_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
}


@dataclass(frozen=True)
class PanelSettings:
    # A fixed list, or a callable returning the current one (re-evaluated per request).
    allowed_roots: Sequence[Path] | Callable[[], Sequence[Path]]
    llm_enabled: bool | Callable[[], bool]
    max_path_chars: int


@dataclass(frozen=True)
class Asset:
    body: bytes
    media_type: str


def load_assets(static_dir: Path = STATIC_DIR) -> dict[str, Asset]:
    """Map ``"js/app.js"``-style names to file contents (only known types, no symlinks)."""
    assets: dict[str, Asset] = {}
    for path in sorted(static_dir.rglob("*")):
        media_type = MEDIA_TYPES.get(path.suffix)
        if media_type is None or path.is_symlink() or not path.is_file():
            continue
        assets[path.relative_to(static_dir).as_posix()] = Asset(path.read_bytes(), media_type)
    if INDEX_FILE not in assets:
        raise RuntimeError("web panel is missing index.html")
    return assets


def _forbidden() -> JSONResponse:
    return JSONResponse(
        status_code=403,
        content={"detail": "the web panel is only available from this computer"},
        headers=PANEL_HEADERS,
    )


def _not_found() -> JSONResponse:
    return JSONResponse(status_code=404, content={"detail": "Not Found"}, headers=PANEL_HEADERS)


def _asset_response(asset: Asset) -> Response:
    return Response(content=asset.body, media_type=asset.media_type, headers=PANEL_HEADERS)


def panel_config(settings: PanelSettings) -> dict[str, Any]:
    roots = settings.allowed_roots() if callable(settings.allowed_roots) else settings.allowed_roots
    return {
        "allowed_roots": [str(root.expanduser().resolve()) for root in roots],
        "llm_available": settings.llm_enabled() if callable(settings.llm_enabled) else settings.llm_enabled,
        "max_path_chars": settings.max_path_chars,
    }


def mount_panel(app: FastAPI, settings: PanelSettings, static_dir: Path = STATIC_DIR) -> None:
    """Attach the panel routes to ``app``. They are hidden from the OpenAPI schema."""
    assets = load_assets(static_dir)
    index = assets[INDEX_FILE]

    @app.get("/", include_in_schema=False)
    def root() -> Response:
        return RedirectResponse(f"{UI_PREFIX}/", status_code=307)

    @app.get(UI_PREFIX, include_in_schema=False)
    def ui_no_slash() -> Response:
        return RedirectResponse(f"{UI_PREFIX}/", status_code=307)

    @app.get(f"{UI_PREFIX}/", include_in_schema=False)
    def ui_index(request: Request) -> Response:
        if not is_loopback_request(request):
            return _forbidden()
        return _asset_response(index)

    @app.get(f"{UI_PREFIX}/config", include_in_schema=False)
    def ui_config(request: Request) -> Response:
        if not is_loopback_request(request):
            return _forbidden()
        return JSONResponse(panel_config(settings), headers=PANEL_HEADERS)

    @app.get(f"{UI_PREFIX}/assets/{{name:path}}", include_in_schema=False)
    def ui_asset(name: str, request: Request) -> Response:
        if not is_loopback_request(request):
            return _forbidden()
        asset = assets.get(name)
        if asset is None or name == INDEX_FILE:
            return _not_found()
        return _asset_response(asset)
