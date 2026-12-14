"""Location of the per-user ARGUS profile (``state.json``, ``experience.db``, backups).

``ARGUS_STATE_DIR`` overrides it (tests always set it, so they never touch a
real profile); otherwise ``~/.argus`` of the OS user running ARGUS. Kept free
of optional dependencies so the CLI can use it without the ``[api]`` extra.
"""

from __future__ import annotations

import os
from pathlib import Path

STATE_DIR_ENV = "ARGUS_STATE_DIR"


def default_state_dir() -> Path:
    override = os.environ.get(STATE_DIR_ENV, "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".argus"
