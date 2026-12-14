"""LLM mode switch for the web panel, applied without restarting ``argus-api``.

Effective state, evaluated on every request (nothing is frozen at startup):

* the panel is off (``ARGUS_API_ENABLE_UI=0``): exactly the old behaviour,
  ``ARGUS_API_ENABLE_LLM`` decides and the user's state file is not consulted;
* otherwise, if the user ticked or unticked the checkbox, that choice
  (``llm.enabled`` in ``~/.argus/state.json``) wins;
* if they never touched it (``enabled: null``), ``ARGUS_API_ENABLE_LLM`` decides.

The per-scan opt-in is unchanged: a scan uses the LLM only if the mode is on
*and* the request says ``"llm": true``.

API key: ``ANTHROPIC_API_KEY`` / ``ANTHROPIC_AUTH_TOKEN`` from the environment,
or a key the user typed into the panel, kept in their own state file (``0600``
on POSIX, never in the repository). A saved key takes precedence. The key is
write-only over HTTP: responses carry ``has_api_key``, its source and the last
four characters, never the key itself.

``GET /api/v1/llm``    status
``PATCH /api/v1/llm``  ``{"enabled": true|false|null, "api_key": "..."|null}``
"""

from __future__ import annotations

import importlib.util
import os
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from argus.api.guards import PanelGuards
from argus.api.roots_manager import API_KEY_PATTERN, MAX_API_KEY_CHARS, RootsManager
from argus.web.security import PANEL_HEADERS

ENV_KEY_NAMES = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
PROVIDER = "anthropic"


class LlmUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    api_key: str | None = Field(default=None, max_length=MAX_API_KEY_CHARS)

    @field_validator("api_key")
    @classmethod
    def _check_key(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not API_KEY_PATTERN.match(value):
            raise ValueError("api_key must be 20-512 printable characters without spaces")
        return value


def _env_key() -> str | None:
    for name in ENV_KEY_NAMES:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return None


def _hint(key: str) -> str:
    return "…" + key[-4:]


class LlmController:
    def __init__(self, manager: RootsManager, *, env_enabled: bool, ui_enabled: bool) -> None:
        self.manager = manager
        self.env_enabled = env_enabled
        self.ui_enabled = ui_enabled

    def _user(self) -> dict[str, Any]:
        if not self.ui_enabled:
            return {"enabled": None, "api_key": None}
        return self.manager.llm_settings()

    def enabled(self) -> bool:
        choice = self._user()["enabled"]
        return self.env_enabled if choice is None else choice

    def api_key(self) -> str | None:
        """Key to pass to the provider explicitly (``None``: let the SDK read the env)."""
        return self._user()["api_key"]

    def status(self) -> dict[str, Any]:
        user = self._user()
        saved, env = user["api_key"], _env_key()
        key = saved or env
        return {
            "enabled": self.enabled(),
            "source": "env" if user["enabled"] is None else "user",
            "env_enabled": self.env_enabled,
            "user_choice": user["enabled"],
            "configured_provider": PROVIDER,
            "provider_installed": importlib.util.find_spec("anthropic") is not None,
            "has_api_key": key is not None,
            "key_source": "state" if saved else ("env" if env else None),
            "key_hint": _hint(key) if key else None,
        }


def mount_llm_api(app: FastAPI, controller: LlmController, guards: PanelGuards) -> None:
    @app.get("/api/v1/llm", include_in_schema=False)
    def get_llm(request: Request) -> JSONResponse:
        guards.read(request)
        return JSONResponse(controller.status(), headers=PANEL_HEADERS)

    @app.patch("/api/v1/llm", include_in_schema=False)
    def patch_llm(body: LlmUpdate, request: Request) -> JSONResponse:
        guards.write(request)
        updates = {name: getattr(body, name) for name in body.model_fields_set}
        if updates:
            controller.manager.update_llm_settings(updates)
        return JSONResponse(controller.status(), headers=PANEL_HEADERS)
