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
or a key the user typed into the panel, kept in the OS secret store (Windows
Credential Manager, macOS Keychain, Secret Service; Windows DPAPI as a
fallback, see :mod:`argus.api.secret_store`). ``state.json`` only records that a
key exists, where, and its last four characters. A plaintext key written by an
older version is moved to the secret store and removed from ``state.json`` on
start. A saved key takes precedence over the environment. The key is
write-only over HTTP: responses never contain it.

``GET /api/v1/llm``    status
``PATCH /api/v1/llm``  ``{"enabled": true|false|null, "api_key": "..."|null}``
"""

from __future__ import annotations

import importlib.util
import logging
import os
import threading
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from argus.api.guards import PanelGuards
from argus.api.paths import ApiError
from argus.api.roots_manager import API_KEY_PATTERN, DEFAULT_LLM_SETTINGS, MAX_API_KEY_CHARS, RootsManager
from argus.api.secret_store import SecretStore, SecretStoreError, select_secret_store
from argus.web.security import PANEL_HEADERS

logger = logging.getLogger("argus.api.llm")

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
    def __init__(
        self,
        manager: RootsManager,
        *,
        env_enabled: bool,
        ui_enabled: bool,
        store: SecretStore | None = None,
    ) -> None:
        self.manager = manager
        self.env_enabled = env_enabled
        self.ui_enabled = ui_enabled
        self.store = store if store is not None else select_secret_store(manager.state_dir)
        self._lock = threading.Lock()

    # ------------------------------------------------------------ migration
    def migrate_legacy_key(self) -> None:
        """Move a plaintext ``llm.api_key`` from state.json into the secret store."""
        if self.manager.legacy_api_key() is None:
            return
        with self._lock:
            legacy = self.manager.legacy_api_key()
            if legacy is None:
                return
            if not legacy:  # unusable leftover: just rewrite the file without it
                self.manager.update_llm_settings({})
                return
            try:
                self.store.set(legacy)
            except SecretStoreError:
                # Never keep a plaintext secret: drop it and tell the user to re-enter it
                # or to use the environment variable.
                logger.warning("plaintext API key removed from state.json: no secure store to move it to")
                self.manager.update_llm_settings({
                    "has_secret": False, "secret_backend": None, "key_hint": None, "legacy_key_dropped": True,
                })
                return
            self.manager.update_llm_settings({
                "has_secret": True, "secret_backend": self.store.name, "key_hint": _hint(legacy),
                "legacy_key_dropped": False,
            })
            logger.info("API key moved from state.json to %s", self.store.name)

    # ---------------------------------------------------------------- state
    def _user(self) -> dict[str, Any]:
        if not self.ui_enabled:
            return dict(DEFAULT_LLM_SETTINGS)
        self.migrate_legacy_key()
        return self.manager.llm_settings()

    def enabled(self) -> bool:
        choice = self._user()["enabled"]
        return self.env_enabled if choice is None else choice

    def api_key(self) -> str | None:
        """Saved key for the provider, read now (``None``: let the SDK read the env)."""
        if not self._user()["has_secret"]:
            return None
        return self.store.get()

    def set_enabled(self, enabled: bool | None) -> None:
        self.manager.update_llm_settings({"enabled": enabled})

    def save_key(self, key: str) -> None:
        with self._lock:
            try:
                self.store.set(key)
            except SecretStoreError as exc:
                raise ApiError(503, str(exc)) from None
            self.manager.update_llm_settings({
                "has_secret": True, "secret_backend": self.store.name, "key_hint": _hint(key),
                "legacy_key_dropped": False,
            })

    def clear_key(self) -> None:
        with self._lock:
            try:
                self.store.delete()
            except SecretStoreError as exc:
                raise ApiError(503, str(exc)) from None
            self.manager.update_llm_settings({
                "has_secret": False, "secret_backend": None, "key_hint": None, "legacy_key_dropped": False,
            })

    def status(self) -> dict[str, Any]:
        user = self._user()
        env = _env_key()
        saved = user["has_secret"]
        if saved:
            key_source, hint = user["secret_backend"], user["key_hint"]
        elif env:
            key_source, hint = "env", _hint(env)
        else:
            key_source, hint = None, None
        return {
            "enabled": self.enabled(),
            "source": "env" if user["enabled"] is None else "user",
            "env_enabled": self.env_enabled,
            "user_choice": user["enabled"],
            "configured_provider": PROVIDER,
            "provider_installed": importlib.util.find_spec("anthropic") is not None,
            "has_api_key": saved or env is not None,
            "key_source": key_source,
            "key_hint": hint,
            "secure_storage": self.store.available,
            "secure_storage_backend": self.store.name,
            "secure_storage_label": self.store.label,
            "legacy_key_dropped": user["legacy_key_dropped"],
        }


def mount_llm_api(app: FastAPI, controller: LlmController, guards: PanelGuards) -> None:
    @app.get("/api/v1/llm", include_in_schema=False)
    def get_llm(request: Request) -> JSONResponse:
        guards.read(request)
        return JSONResponse(controller.status(), headers=PANEL_HEADERS)

    @app.patch("/api/v1/llm", include_in_schema=False)
    def patch_llm(body: LlmUpdate, request: Request) -> JSONResponse:
        guards.write(request)
        if "api_key" in body.model_fields_set:
            if body.api_key is None:
                controller.clear_key()
            else:
                controller.save_key(body.api_key)
        if "enabled" in body.model_fields_set:
            controller.set_enabled(body.enabled)
        return JSONResponse(controller.status(), headers=PANEL_HEADERS)
