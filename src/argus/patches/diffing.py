"""Unified diffs for patch previews, with every line passed through a masker."""

from __future__ import annotations

import difflib
from collections.abc import Callable

MAX_DIFF_CHARS = 20_000


def masked_unified_diff(
    original: str, patched: str, file_path: str, mask: Callable[[str], str], context: int = 3
) -> str:
    """``git``-style diff of two texts. Lines are masked one by one, so a
    secret on a removed line is shown as ``ab***yz``; the diff is a review
    aid and is never applied as text."""
    lines = difflib.unified_diff(
        original.splitlines(),
        patched.splitlines(),
        fromfile=f"a/{file_path}",
        tofile=f"b/{file_path}",
        n=context,
        lineterm="",
    )
    out = []
    for line in lines:
        if line.startswith(("---", "+++", "@@")):
            out.append(line)
        else:
            out.append(line[:1] + mask(line[1:]))
    text = "\n".join(out) + "\n"
    return text if len(text) <= MAX_DIFF_CHARS else text[:MAX_DIFF_CHARS] + "\n... diff truncated ...\n"


def changed_line_count(original: str, patched: str) -> int:
    """Number of added + removed lines."""
    return sum(
        1
        for line in difflib.unified_diff(original.splitlines(), patched.splitlines(), lineterm="", n=0)
        if line[:1] in "+-" and not line.startswith(("---", "+++"))
    )
