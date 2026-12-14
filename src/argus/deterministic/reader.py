"""Bounded, symlink-safe reading of collected text files."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

from argus.models import FileItem


def read_text(item: FileItem, max_bytes: int) -> str | None:
    """Return file text, or ``None`` if the file grew past ``max_bytes`` since
    collection or cannot be read. Never follows symlinks; invalid UTF-8 bytes
    are replaced instead of crashing the scan."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(Path(item.path), flags)
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError:
        return None
    if len(data) > max_bytes:
        return None
    return data.decode("utf-8", errors="replace")


def iter_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield ``(line_number, line)`` with 1-based numbers and no line endings."""
    for number, line in enumerate(text.splitlines(), start=1):
        yield number, line
