"""Optional SHANNON adapter over HTTP (panel-only, see :mod:`argus.integrations.shannon`).

``GET  /api/v1/integrations/shannon``                status and why it is (un)available
``POST /api/v1/integrations/shannon/runs``           manual run: ``{"url", "repo_path", "confirm", "ack"}``
``GET  /api/v1/integrations/shannon/runs/{id}``      run state and log tail
``POST /api/v1/integrations/shannon/runs/{id}/stop`` stop a run
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from argus.api.guards import PanelGuards
from argus.api.paths import MAX_PATH_CHARS, ApiError, resolve_target
from argus.api.roots_manager import RootsManager
from argus.integrations.shannon import ShannonAdapter, ShannonError
from argus.web.security import PANEL_HEADERS

PREFIX = "/api/v1/integrations/shannon"


class ShannonRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=8, max_length=2048)
    repo_path: str = Field(min_length=1, max_length=MAX_PATH_CHARS)
    confirm: bool = False
    ack: str = Field(default="", max_length=200)


def _ok(body: dict[str, Any], status_code: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status_code, headers=PANEL_HEADERS)


def mount_shannon_api(app: FastAPI, adapter: ShannonAdapter, roots: RootsManager, guards: PanelGuards) -> None:
    def call(fn: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except ShannonError as exc:
            raise ApiError(exc.status_code, exc.detail) from None

    @app.get(PREFIX, include_in_schema=False)
    def status(request: Request) -> JSONResponse:
        guards.read(request)
        return _ok(adapter.status())

    @app.post(f"{PREFIX}/runs", include_in_schema=False)
    def start(body: ShannonRunRequest, request: Request) -> JSONResponse:
        guards.write(request)
        repo = resolve_target(body.repo_path, roots.effective_roots())  # 403 outside the allowed roots
        return _ok(call(adapter.start, url=body.url, repo=repo, confirm=body.confirm, ack=body.ack), 202)

    @app.get(PREFIX + "/runs/{job_id}", include_in_schema=False)
    def job(job_id: str, request: Request) -> JSONResponse:
        guards.read(request)
        return _ok(call(adapter.job, job_id))

    @app.post(PREFIX + "/runs/{job_id}/stop", include_in_schema=False)
    def stop(job_id: str, request: Request) -> JSONResponse:
        guards.write(request)
        return _ok(call(adapter.stop, job_id))
