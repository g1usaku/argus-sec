"""Red -> Blue -> Analyst, patches and experience memory over HTTP (panel-only).

``POST   /api/v1/agents/runs``            run the agents on an allowed folder (preview only)
``GET    /api/v1/patches/{id}``           patch preview + live file state (ready / changed / applied)
``POST   /api/v1/patches/{id}/apply``     write the patch: ``{"confirm": true}``
``POST   /api/v1/patches/{id}/revert``    restore the backup: ``{"confirm": true}``
``GET    /api/v1/experience``             memory statistics
``POST   /api/v1/experience/feedback``    ``{"fingerprint": ..., "verdict": "confirmed"|"false_positive"}``
``DELETE /api/v1/experience``             forget everything

All endpoints use the panel guards (:mod:`argus.api.guards`): panel enabled
(``ARGUS_API_ENABLE_UI=1``), loopback client, and for anything that changes
state the ``X-Argus-Client`` header and a same-origin request. Folder and file
paths are re-validated against the live allowed roots on every call.
"""

from __future__ import annotations

import asyncio
import re
import threading
from collections.abc import Callable
from typing import Any, Literal

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from argus.agents.client import LLMClient, LLMConfigError
from argus.api.guards import PanelGuards
from argus.api.paths import MAX_PATH_CHARS, ApiError, resolve_target
from argus.api.roots_manager import RootsManager
from argus.api.scan_options import LimitOverrides, ScanFilters, apply_filters, apply_overrides
from argus.deterministic.rules import RulesConfig
from argus.models import ScanLimits
from argus.patches.service import PatchError, PatchRecord, PatchService
from argus.redblue.memory import ExperienceStore
from argus.redblue.pipeline import run_agents
from argus.reporter import ReportSanitizationError, sanitize_text
from argus.web.security import PANEL_HEADERS

API_PREFIX = "/api/v1"
PATCH_ID = r"^PATCH-[0-9a-f]{12}$"


class AgentRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=MAX_PATH_CHARS)
    llm: bool = False
    limits: LimitOverrides | None = None
    filters: ScanFilters | None = None

    @field_validator("path")
    @classmethod
    def _clean(cls, value: str) -> str:
        if "\x00" in value or not value.strip():
            raise ValueError("path must be a non-blank string without NUL bytes")
        return value.strip()


class Confirm(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm: bool = False


class Feedback(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    verdict: Literal["confirmed", "false_positive"]
    vector: str = Field(default="unknown", max_length=64, pattern=r"^[a-z_]+$")
    note: str | None = Field(default=None, max_length=500)


def _ok(body: dict[str, Any], status_code: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status_code, headers=PANEL_HEADERS)


def _patch_error(exc: PatchError) -> ApiError:
    return ApiError(exc.status_code, exc.detail)


def mount_agent_api(
    app: FastAPI,
    *,
    roots: RootsManager,
    guards: PanelGuards,
    base_limits: ScanLimits,
    rules: RulesConfig,
    scan_slots: threading.BoundedSemaphore,
    llm_enabled: Callable[[], bool],
    make_llm: Callable[[ScanLimits], LLMClient],
) -> tuple[ExperienceStore, PatchService]:
    memory = ExperienceStore(roots.state_dir)

    def record_outcome(record: PatchRecord, outcome: str) -> None:
        memory.record_patch_outcome(record.draft.fingerprint, record.draft.vector, record.proposal.fix_id, outcome)

    patches = PatchService(roots.state_dir, mask=lambda s: sanitize_text(s, rules), on_outcome=record_outcome)

    @app.post(f"{API_PREFIX}/agents/runs", include_in_schema=False)
    def run(body: AgentRunRequest, request: Request) -> JSONResponse:
        guards.write(request)
        if body.llm and not llm_enabled():
            raise ApiError(403, "LLM mode is disabled on this server (set ARGUS_API_ENABLE_LLM=1 or enable it in the web panel)")
        target = resolve_target(body.path, roots.effective_roots())
        limits = apply_filters(apply_overrides(base_limits, body.limits), body.filters)
        if not scan_slots.acquire(blocking=False):
            raise ApiError(429, "another scan is running; retry later")
        try:
            llm = None
            if body.llm:
                try:
                    llm = make_llm(limits)
                except LLMConfigError:
                    raise ApiError(503, "LLM provider is not configured on this server") from None
            try:
                result = asyncio.run(run_agents(target, limits, rules, memory=memory, llm=llm))
            except LLMConfigError:
                raise ApiError(503, "LLM provider rejected the server's configuration") from None
            except ReportSanitizationError:
                raise ApiError(500, "report withheld: sanitisation check failed") from None
        finally:
            scan_slots.release()
        patches.register(target, result.drafts)
        return _ok({"report": result.report.model_dump(mode="json"), "experience": memory.stats()})

    @app.get(f"{API_PREFIX}/patches/{{patch_id}}", include_in_schema=False)
    def preview(patch_id: str, request: Request) -> JSONResponse:
        guards.read(request)
        _check_id(patch_id)
        try:
            return _ok(patches.preview(patch_id, roots.effective_roots()))
        except PatchError as exc:
            raise _patch_error(exc) from None

    @app.post(f"{API_PREFIX}/patches/{{patch_id}}/apply", include_in_schema=False)
    def apply(patch_id: str, body: Confirm, request: Request) -> JSONResponse:
        guards.write(request)
        _check_id(patch_id)
        try:
            return _ok(patches.apply(patch_id, roots.effective_roots(), confirm=body.confirm))
        except PatchError as exc:
            raise _patch_error(exc) from None

    @app.post(f"{API_PREFIX}/patches/{{patch_id}}/revert", include_in_schema=False)
    def revert(patch_id: str, body: Confirm, request: Request) -> JSONResponse:
        guards.write(request)
        _check_id(patch_id)
        try:
            return _ok(patches.revert(patch_id, roots.effective_roots(), confirm=body.confirm))
        except PatchError as exc:
            raise _patch_error(exc) from None

    @app.get(f"{API_PREFIX}/experience", include_in_schema=False)
    def experience(request: Request) -> JSONResponse:
        guards.read(request)
        return _ok({"experience": memory.stats(), "location": "experience.db in your ARGUS profile"})

    @app.post(f"{API_PREFIX}/experience/feedback", include_in_schema=False)
    def feedback(body: Feedback, request: Request) -> JSONResponse:
        guards.write(request)
        memory.record_user_verdict(body.fingerprint, body.verdict, vector=body.vector, note=body.note)
        return _ok({"experience": memory.stats()})

    @app.delete(f"{API_PREFIX}/experience", include_in_schema=False)
    def forget(request: Request) -> JSONResponse:
        guards.write(request)
        memory.clear()
        return _ok({"experience": memory.stats()})

    return memory, patches


def _check_id(patch_id: str) -> None:
    if not re.match(PATCH_ID, patch_id):
        raise ApiError(404, "unknown or expired patch; run the agents again")
