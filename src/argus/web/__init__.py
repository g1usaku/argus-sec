"""ARGUS local web panel: a static single-page UI served by ``argus-api``.

The panel is plain HTML/CSS/ES modules (no Node.js, npm or bundler) shipped
inside the package. :func:`mount_panel` attaches it to the FastAPI app built by
:func:`argus.api.create_app`; it adds read-only routes only and never changes
how ``POST /scans`` validates paths, limits or LLM mode.
"""

from __future__ import annotations

from argus.web.routes import PanelSettings, mount_panel
from argus.web.security import DEFAULT_TRUSTED_HOSTS, install_host_guard, normalize_host

__all__ = [
    "DEFAULT_TRUSTED_HOSTS",
    "PanelSettings",
    "install_host_guard",
    "mount_panel",
    "normalize_host",
]
