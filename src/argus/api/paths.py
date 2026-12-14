"""Shared path validation for every endpoint that touches the filesystem.

``POST /scans``, ``GET /api/v1/browse`` and ``POST /api/v1/roots`` all go
through :func:`resolve_target`, so there is exactly one place that decides
whether a path is inside the directories the user allowed.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

MAX_PATH_CHARS = 4096


class ApiError(Exception):
    def __init__(self, status_code: int, detail: str) -> None:
        self.status_code = status_code
        self.detail = detail


def check_raw_path(raw: str) -> str:
    """Reject values no filesystem path can have; return the stripped value."""
    value = raw.strip()
    if not value:
        raise ApiError(400, "path must not be blank")
    if "\x00" in value:
        raise ApiError(400, "path must not contain NUL bytes")
    if len(value) > MAX_PATH_CHARS:
        raise ApiError(400, "path is too long")
    return value


def resolve_existing_dir(raw: str) -> Path:
    """Resolve ``raw`` (symlinks included) to an existing directory."""
    try:
        target = Path(check_raw_path(raw)).expanduser().resolve(strict=True)
    except (FileNotFoundError, NotADirectoryError):
        raise ApiError(404, "path does not exist") from None
    except (OSError, RuntimeError):  # permission problems, symlink loops
        raise ApiError(400, "path cannot be resolved") from None
    if not target.is_dir():
        raise ApiError(400, "path is not a directory")
    return target


def is_within(target: Path, roots: Sequence[Path]) -> bool:
    """``target`` and ``roots`` must already be resolved."""
    return any(target == root or target.is_relative_to(root) for root in roots)


def containing_root(target: Path, roots: Sequence[Path]) -> Path | None:
    """The outermost root that contains ``target`` (used for breadcrumbs)."""
    matches = [root for root in roots if target == root or target.is_relative_to(root)]
    return min(matches, key=lambda r: len(r.parts)) if matches else None


def resolve_target(raw: str, allowed_roots: Sequence[Path]) -> Path:
    """Resolve ``raw`` and make sure it is an existing directory inside an allowed root.

    ``..`` segments and symlinks are resolved *before* the check, so neither
    ``root/../etc`` nor ``root/link -> /etc`` gets out.
    """
    candidate = Path(check_raw_path(raw)).expanduser()
    roots = [root.expanduser().resolve() for root in allowed_roots]
    try:
        # Containment first, on the lexically resolved path, so a request for
        # a folder outside the roots cannot probe whether it exists (403, not 404).
        if not is_within(candidate.resolve(strict=False), roots):
            raise ApiError(403, "path is outside the directories this server may scan")
        target = candidate.resolve(strict=True)
    except (FileNotFoundError, NotADirectoryError):
        raise ApiError(404, "path does not exist") from None
    except (OSError, RuntimeError):
        raise ApiError(400, "path cannot be resolved") from None
    if not is_within(target, roots):  # e.g. a symlink created in between
        raise ApiError(403, "path is outside the directories this server may scan")
    if not target.is_dir():
        raise ApiError(400, "path is not a directory")
    return target
