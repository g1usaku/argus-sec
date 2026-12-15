"""ARGUS HTTP API (optional: ``pip install -e ".[api]"``).

    argus-api                      # serves on http://127.0.0.1:8000
    GET  /health
    POST /scans  {"path": "...", "format": "json", "llm": false}

Security model (the API scans the *server's* filesystem, so it is local-first):
* binds to 127.0.0.1 by default;
* only directories under the allowed roots can be scanned: the server's
  ``ARGUS_API_ALLOWED_ROOTS`` (os.pathsep-separated, default: the working
  directory) plus folders the user allowed in the web panel, kept per OS user
  in ``~/.argus/state.json`` (see :mod:`argus.api.roots_manager`). The list is
  re-read on every request, so a newly allowed folder works without a
  restart. Symlinks are resolved before the check, so ``allowed/link -> /etc``
  is refused;
* request limits can only *tighten* the server's limits, never loosen them;
* LLM mode must be enabled (``ARGUS_API_ENABLE_LLM=1``, or the checkbox in
  the local web panel, see :mod:`argus.api.llm`) *and* requested per scan, so
  an HTTP call never spends tokens by accident;
* one scan at a time by default (``ARGUS_API_MAX_CONCURRENT_SCANS``), others
  get 429 instead of queueing up on a laptop;
* responses go through the same sanitise-and-verify step as report files;
  validation errors never echo the submitted input; unexpected errors return
  a generic 500 without internals;
* only requests whose ``Host`` header is trusted (loopback names by default,
  ``ARGUS_API_TRUSTED_HOSTS``) are served, which blocks DNS-rebinding attacks
  from web pages open in the same browser;
* the web panel (``/ui/``, see :mod:`argus.web`) is a static client of this
  API: it answers loopback clients only and can be switched off with
  ``ARGUS_API_ENABLE_UI=0``. Its folder endpoints (``/api/v1/roots``,
  ``/api/v1/browse``, see :mod:`argus.api.folders`) follow the same rules, and
  changing the allowed folders also needs a same-origin request.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from argus import __version__
from argus.api.agents import mount_agent_api
from argus.api.folders import mount_folder_api
from argus.api.shannon import mount_shannon_api
from argus.integrations.shannon import ShannonAdapter
from argus.api.guards import make_guards
from argus.api.llm import LlmController, mount_llm_api
from argus.api.paths import MAX_PATH_CHARS, ApiError, resolve_target
from argus.api.scan_options import LimitOverrides, ScanFilters, apply_filters, apply_overrides
from argus.api.roots_manager import RootsManager, default_state_dir
from argus.agents.client import LLMClient, LLMConfigError
from argus.collector import LimitsConfigError, load_limits
from argus.deterministic.rules import RulesConfig, RulesConfigError, load_rules
from argus.models import ScanLimits, Severity
from argus.scan_warnings import ScanWarning, build_warnings
from argus.pipeline import run_scan
from argus.reporter import ReportSanitizationError, max_severity, render_json, render_markdown
from argus.web import DEFAULT_TRUSTED_HOSTS, PanelSettings, install_host_guard, mount_panel

logger = logging.getLogger("argus.api")

__all__ = [
    "MAX_PATH_CHARS",
    "ApiError",
    "ApiSettings",
    "RootsManager",
    "create_app",
    "main",
    "resolve_target",
]


# --------------------------------------------------------------------------- #
# Request / response models
# --------------------------------------------------------------------------- #
class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=MAX_PATH_CHARS)
    format: Literal["json", "markdown", "both"] = "json"
    llm: bool = False
    limits: LimitOverrides | None = None
    filters: ScanFilters | None = None

    @field_validator("path")
    @classmethod
    def _clean_path(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("path must not contain NUL bytes")
        if not value.strip():
            raise ValueError("path must not be blank")
        return value.strip()


class ScanSummary(BaseModel):
    files_collected: int
    files_skipped: int
    findings_total: int
    findings_by_severity: dict[str, int]
    findings_by_category: dict[str, int]
    findings_verified: int
    max_severity: Severity | None
    llm_enabled: bool


class ScanResponse(BaseModel):
    summary: ScanSummary
    warnings: list[ScanWarning] = Field(default_factory=list)
    report: dict[str, Any] | None = None
    markdown: str | None = None


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #
@dataclass
class ApiSettings:
    allowed_roots: list[Path] = field(default_factory=lambda: [Path.cwd()])
    limits_path: Path | None = None
    rules_path: Path | None = None
    llm_enabled: bool = False
    max_concurrent_scans: int = 1
    ui_enabled: bool = True
    trusted_hosts: tuple[str, ...] = DEFAULT_TRUSTED_HOSTS
    # Per-user state (allowed folders, panel preferences); None -> ARGUS_STATE_DIR or ~/.argus
    state_dir: Path | None = None

    @classmethod
    def from_env(cls) -> ApiSettings:
        roots = os.environ.get("ARGUS_API_ALLOWED_ROOTS")
        return cls(
            allowed_roots=[Path(p) for p in roots.split(os.pathsep) if p] if roots else [Path.cwd()],
            limits_path=_env_path("ARGUS_LIMITS_PATH"),
            rules_path=_env_path("ARGUS_RULES_PATH"),
            llm_enabled=os.environ.get("ARGUS_API_ENABLE_LLM", "0") == "1",
            max_concurrent_scans=int(os.environ.get("ARGUS_API_MAX_CONCURRENT_SCANS", "1")),
            ui_enabled=os.environ.get("ARGUS_API_ENABLE_UI", "1") == "1",
            trusted_hosts=_trusted_hosts_from_env(),
            state_dir=_env_path("ARGUS_STATE_DIR"),
        )


_WILDCARD_BINDS = frozenset({"0.0.0.0", "::", ""})


def _trusted_hosts_from_env() -> tuple[str, ...]:
    """Loopback names, plus the bind address if it is a specific one, plus
    ``ARGUS_API_TRUSTED_HOSTS`` (comma-separated; ``*`` disables the check)."""
    hosts = list(DEFAULT_TRUSTED_HOSTS)
    bind = os.environ.get("ARGUS_API_HOST", "127.0.0.1").strip()
    if bind not in _WILDCARD_BINDS:
        hosts.append(bind)
    extra = os.environ.get("ARGUS_API_TRUSTED_HOSTS", "")
    hosts.extend(h.strip() for h in extra.split(",") if h.strip())
    return tuple(dict.fromkeys(hosts))


def _env_path(name: str) -> Path | None:
    value = os.environ.get(name)
    return Path(value) if value else None


def summarize(stats: dict[str, int], llm_enabled: bool, worst: Severity | None) -> ScanSummary:
    return ScanSummary(
        files_collected=stats.get("collected_files", 0),
        files_skipped=stats.get("skipped_files", 0),
        findings_total=stats.get("findings_total", 0),
        findings_by_severity={s.value: stats.get(f"findings_{s.value}", 0) for s in Severity},
        findings_by_category={c: stats.get(f"findings_{c}", 0) for c in ("secret", "config", "logic")},
        findings_verified=stats.get("findings_verified", 0),
        max_severity=worst,
        llm_enabled=llm_enabled,
    )


# --------------------------------------------------------------------------- #
# App factory
# --------------------------------------------------------------------------- #
def _default_llm_factory(limits: ScanLimits, api_key: str | None = None) -> LLMClient:
    from argus.cli import build_llm_client

    return build_llm_client(limits, api_key)


def create_app(
    settings: ApiSettings | None = None,
    *,
    llm_factory: Callable[[ScanLimits], LLMClient] | None = None,
    shannon_adapter: ShannonAdapter | None = None,
) -> FastAPI:
    settings = settings or ApiSettings.from_env()
    scan_slots = threading.BoundedSemaphore(max(1, settings.max_concurrent_scans))
    roots = RootsManager(settings.allowed_roots, settings.state_dir)
    if settings.ui_enabled:
        roots.ensure_initialized()  # first start: an empty state in this user's home
    llm_mode = LlmController(roots, env_enabled=settings.llm_enabled, ui_enabled=settings.ui_enabled)
    if settings.ui_enabled:
        llm_mode.migrate_legacy_key()  # plaintext key from an older version -> OS secret store

    def make_llm(limits: ScanLimits) -> LLMClient:
        if llm_factory is not None:
            return llm_factory(limits)
        return _default_llm_factory(limits, llm_mode.api_key())  # key read now, not at startup

    # Fail at startup, not on the first request, if the server's config is broken.
    base_limits = load_limits(settings.limits_path)
    rules: RulesConfig = load_rules(settings.rules_path)

    app = FastAPI(title="ARGUS", version=__version__, description="Security scanner for code, secrets and configs.")
    install_host_guard(app, settings.trusted_hosts)

    @app.exception_handler(ApiError)
    async def _api_error(_: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Same shape as FastAPI's default, minus "input"/"ctx": never echo submitted data.
        errors = [
            {"loc": list(err.get("loc", ())), "msg": err.get("msg", ""), "type": err.get("type", "")}
            for err in exc.errors()
        ]
        return JSONResponse(status_code=422, content={"detail": errors})

    @app.exception_handler(Exception)
    async def _unexpected(_: Request, exc: Exception) -> JSONResponse:
        logger.error("unhandled error during request: %s", type(exc).__name__)
        return JSONResponse(status_code=500, content={"detail": "internal error"})

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "llm_available": llm_mode.enabled()}

    @app.post("/scans", response_model=ScanResponse, response_model_exclude_unset=True)
    def create_scan(request: ScanRequest) -> ScanResponse:
        # Sync endpoint: FastAPI runs it in a worker thread, so the blocking
        # file walk does not stall the event loop.
        if request.llm and not llm_mode.enabled():  # live: the panel switch applies immediately
            raise ApiError(403, "LLM mode is disabled on this server (set ARGUS_API_ENABLE_LLM=1 or enable it in the web panel)")
        # Same live root list as the panel: folders allowed a second ago count.
        target = resolve_target(request.path, roots.effective_roots())
        limits = apply_filters(apply_overrides(base_limits, request.limits), request.filters)

        if not scan_slots.acquire(blocking=False):
            raise ApiError(429, "another scan is running; retry later")
        try:
            llm = None
            if request.llm:
                try:
                    llm = make_llm(limits)
                except LLMConfigError:
                    raise ApiError(503, "LLM provider is not configured on this server") from None
            try:
                report = run_scan(target, limits, rules, llm=llm)
            except LLMConfigError:
                raise ApiError(503, "LLM provider rejected the server's configuration") from None
            report = report.model_copy(update={"target_path": target.name})

            try:
                response = ScanResponse(
                    summary=summarize(report.stats, llm is not None, max_severity(report))
                )
                # Additive field: present only when limits made the result incomplete.
                warnings = [w for w in build_warnings(report.stats, limits) if w.level == "warning"]
                if warnings:
                    response.warnings = warnings
                if request.format in ("json", "both"):
                    response.report = json.loads(render_json(report, rules))
                if request.format in ("markdown", "both"):
                    response.markdown = render_markdown(report, rules)
            except ReportSanitizationError:
                raise ApiError(500, "report withheld: sanitisation check failed") from None
            return response
        finally:
            scan_slots.release()

    panel_guards = make_guards(ui_enabled=settings.ui_enabled, trusted_hosts=settings.trusted_hosts)
    mount_folder_api(app, roots, ui_enabled=settings.ui_enabled, trusted_hosts=settings.trusted_hosts)
    mount_llm_api(app, llm_mode, panel_guards)
    memory, patches = mount_agent_api(
        app,
        roots=roots,
        guards=panel_guards,
        base_limits=base_limits,
        rules=rules,
        scan_slots=scan_slots,
        llm_enabled=llm_mode.enabled,
        make_llm=make_llm,
    )
    # Optional and inert: only reads ARGUS_SHANNON_* settings, never installs or starts anything.
    shannon = shannon_adapter or ShannonAdapter.from_env(roots.state_dir)
    mount_shannon_api(app, shannon, roots, panel_guards)
    app.state.roots_manager = roots
    app.state.experience = memory
    app.state.patches = patches
    app.state.shannon = shannon
    if settings.ui_enabled:
        mount_panel(
            app,
            PanelSettings(
                allowed_roots=roots.effective_roots,
                llm_enabled=llm_mode.enabled,
                max_path_chars=MAX_PATH_CHARS,
            ),
        )
    return app


def main() -> None:  # pragma: no cover - thin launcher
    import uvicorn

    host = os.environ.get("ARGUS_API_HOST", "127.0.0.1")
    port = int(os.environ.get("ARGUS_API_PORT", "8000"))
    try:
        app = create_app()
    except (LimitsConfigError, RulesConfigError) as exc:
        raise SystemExit(f"argus-api: config error: {exc}") from None
    if os.environ.get("ARGUS_API_ENABLE_UI", "1") == "1":
        shown = "127.0.0.1" if host in _WILDCARD_BINDS else host
        shown = f"[{shown}]" if ":" in shown else shown
        print(f"argus-api: web panel at http://{shown}:{port}/ui/ (local access only)")
        print(f"argus-api: folders you allow in the panel are saved to {default_state_dir() / 'state.json'}")
    uvicorn.run(app, host=host, port=port)
