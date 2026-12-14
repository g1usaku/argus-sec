"""Folder access endpoints used by the web panel (``/api/v1/...``).

``GET    /api/v1/roots``              merged allowed roots (server + this OS user)
``POST   /api/v1/roots``              allow a folder: ``{"path": "..."}``
``DELETE /api/v1/roots?path=...``     revoke a folder the user allowed
``GET    /api/v1/roots/suggestions``  home, Desktop, Downloads, Documents, drives
``GET    /api/v1/browse[?path=...]``  live listing of sub-folders (no cache)
``GET    /api/v1/settings``           the user's panel preferences
``PUT    /api/v1/settings``           update them

All of them are panel features: they answer only when the panel is enabled
(``ARGUS_API_ENABLE_UI=1``) and only to loopback clients. Requests that change
state additionally need the ``X-Argus-Client: panel`` header and, if the
browser sends an ``Origin``, a trusted one: a custom header cannot be sent
cross-origin without a CORS preflight, which this server never grants, so a
web page open in the same browser cannot add folders behind the user's back.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from argus.api.browse import describe_root, list_directory
from argus.api.paths import MAX_PATH_CHARS, ApiError, resolve_target
from argus.api.roots_manager import RootsManager
from argus.web.security import ANY_HOST, PANEL_HEADERS, is_loopback_request, normalize_host

API_PREFIX = "/api/v1"
CLIENT_HEADER = "x-argus-client"
CLIENT_HEADER_VALUE = "panel"


class RootRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=MAX_PATH_CHARS)

    @field_validator("path")
    @classmethod
    def _clean(cls, value: str) -> str:
        if "\x00" in value or not value.strip():
            raise ValueError("path must be a non-blank string without NUL bytes")
        return value.strip()


class SettingsUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    last_browse_path: str | None = Field(default=None, max_length=MAX_PATH_CHARS)
    show_hidden: bool | None = None


def _ok(body: dict[str, Any], status_code: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status_code, headers=PANEL_HEADERS)


def mount_folder_api(
    app: FastAPI, manager: RootsManager, *, ui_enabled: bool, trusted_hosts: Iterable[str]
) -> None:
    trusted = frozenset(normalize_host(h) for h in trusted_hosts if h.strip())

    def guard_read(request: Request) -> None:
        if not ui_enabled:
            raise ApiError(403, "folder access from the web panel is disabled (ARGUS_API_ENABLE_UI=0)")
        if not is_loopback_request(request):
            raise ApiError(403, "the web panel is only available from this computer")

    def guard_write(request: Request) -> None:
        guard_read(request)
        if request.headers.get(CLIENT_HEADER, "").strip().lower() != CLIENT_HEADER_VALUE:
            raise ApiError(403, "missing X-Argus-Client header")
        origin = request.headers.get("origin")
        if origin is not None and ANY_HOST not in trusted:
            host = urlsplit(origin).netloc if "://" in origin else ""
            if normalize_host(host) not in trusted:
                raise ApiError(403, "cross-origin requests are not allowed")

    def roots_body() -> dict[str, Any]:
        entries = manager.list_roots()
        return {
            "roots": [e.to_json() for e in entries],
            "needs_setup": not manager.has_user_roots(),
            "state_file": str(manager.state_file),
        }

    @app.get(f"{API_PREFIX}/roots", include_in_schema=False)
    def get_roots(request: Request) -> JSONResponse:
        guard_read(request)
        return _ok(roots_body())

    @app.post(f"{API_PREFIX}/roots", include_in_schema=False)
    def add_root(body: RootRequest, request: Request) -> JSONResponse:
        guard_write(request)
        entry = manager.add_root(body.path)
        return _ok({"root": entry.to_json(), **roots_body()}, status_code=201)

    @app.delete(f"{API_PREFIX}/roots", include_in_schema=False)
    def remove_root(request: Request, path: str = Query(min_length=1, max_length=MAX_PATH_CHARS)) -> JSONResponse:
        guard_write(request)
        manager.remove_root(path)
        return _ok(roots_body())

    @app.get(f"{API_PREFIX}/roots/suggestions", include_in_schema=False)
    def suggestions(request: Request) -> JSONResponse:
        guard_read(request)
        return _ok({"suggestions": manager.suggestions()})

    @app.get(f"{API_PREFIX}/browse", include_in_schema=False)
    def browse(
        request: Request,
        path: str | None = Query(default=None, max_length=MAX_PATH_CHARS),
        show_hidden: bool | None = None,
    ) -> JSONResponse:
        guard_read(request)
        roots = manager.effective_roots()  # read from disk on every request
        if path is None or not path.strip():
            return _ok({
                "current_path": None,
                "parent_path": None,
                "root_path": None,
                "breadcrumbs": [],
                "entries": [describe_root(r) for r in roots],
                "truncated": False,
            })
        hidden = manager.ui_settings()["show_hidden"] if show_hidden is None else show_hidden
        target = resolve_target(path, roots)
        return _ok(list_directory(target, roots, show_hidden=hidden))

    @app.get(f"{API_PREFIX}/settings", include_in_schema=False)
    def get_settings(request: Request) -> JSONResponse:
        guard_read(request)
        return _ok({"settings": manager.ui_settings()})

    @app.put(f"{API_PREFIX}/settings", include_in_schema=False)
    def put_settings(body: SettingsUpdate, request: Request) -> JSONResponse:
        guard_write(request)
        updates = body.model_dump(exclude_unset=True)
        if updates.get("show_hidden") is None:
            updates.pop("show_hidden", None)
        return _ok({"settings": manager.update_ui_settings(updates)})
