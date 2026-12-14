"""Live directory listing for the web panel's folder explorer.

Every call reads the disk with ``os.scandir`` - there is no cache - so a
project that was downloaded, unpacked or created while ``argus-api`` is
running shows up on the next request.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from argus.api.paths import ApiError, containing_root, is_within

MAX_BROWSE_ENTRIES = 2000

_WIN_HIDDEN = getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 0x2) | getattr(stat, "FILE_ATTRIBUTE_SYSTEM", 0x4)


def _iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _is_hidden(entry: os.DirEntry[str], st: os.stat_result) -> bool:
    if entry.name.startswith("."):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & _WIN_HIDDEN)


def _subdir(entry: os.DirEntry[str], roots: Sequence[Path]) -> Path | None:
    """The entry as a directory path the user may open, or ``None``."""
    try:
        if not entry.is_dir(follow_symlinks=True):
            return None
        if entry.is_symlink() or getattr(entry, "is_junction", lambda: False)():
            # A link may only be listed if its target is itself allowed.
            target = Path(entry.path).resolve(strict=True)
            return Path(entry.path) if is_within(target, roots) else None
    except (OSError, RuntimeError):
        return None
    return Path(entry.path)


def describe_root(path: Path) -> dict[str, Any]:
    try:
        modified = _iso(path.stat().st_mtime)
    except OSError:
        modified = None
    return {"name": path.name or str(path), "path": str(path), "modified_at": modified}


def breadcrumbs(target: Path, root: Path) -> list[dict[str, str]]:
    crumbs = [{"name": str(root) if not root.name else root.name, "path": str(root)}]
    current = root
    for part in target.relative_to(root).parts:
        current = current / part
        crumbs.append({"name": part, "path": str(current)})
    return crumbs


def list_directory(target: Path, roots: Sequence[Path], *, show_hidden: bool = False) -> dict[str, Any]:
    """``target`` must already be validated by :func:`argus.api.paths.resolve_target`."""
    root = containing_root(target, roots)
    if root is None:  # defensive: callers validate first
        raise ApiError(403, "path is outside the directories this server may scan")

    folders: list[dict[str, Any]] = []
    truncated = False
    try:
        with os.scandir(target) as it:
            for entry in it:
                path = _subdir(entry, roots)
                if path is None:
                    continue
                try:
                    st = entry.stat(follow_symlinks=True)
                except OSError:
                    continue
                if not show_hidden and _is_hidden(entry, st):
                    continue
                if len(folders) >= MAX_BROWSE_ENTRIES:
                    truncated = True
                    break
                folders.append({"name": entry.name, "path": str(path), "modified_at": _iso(st.st_mtime)})
    except PermissionError:
        raise ApiError(403, "no permission to read this folder") from None
    except OSError:
        raise ApiError(400, "folder cannot be read") from None

    folders.sort(key=lambda f: (f["name"].casefold(), f["name"]))
    parent = target.parent
    parent_path = str(parent) if target != root and parent != target and is_within(parent, roots) else None
    return {
        "current_path": str(target),
        "parent_path": parent_path,
        "root_path": str(root),
        "breadcrumbs": breadcrumbs(target, root),
        "entries": folders,
        "truncated": truncated,
        "read_at": _iso(datetime.now(UTC).timestamp()),
    }
