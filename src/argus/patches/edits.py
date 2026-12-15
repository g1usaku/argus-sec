"""Line edits: the unit a patch is made of, and how to re-apply it to a file
that changed since the preview (e.g. after another patch to the same file)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

REBASE_WINDOW = 200


@dataclass(frozen=True)
class Edit:
    """Replace line ``line`` (1-based) with ``text``; ``insert_before`` adds lines first."""

    line: int
    text: str
    insert_before: tuple[str, ...] = ()


class RebaseConflict(ValueError):
    """The lines a patch was built for are no longer in the file."""


def apply_edits(text: str, edits: Sequence[Edit]) -> str:
    """Apply line edits to ``text`` keeping each line's own line ending."""
    lines = text.splitlines(keepends=True)
    default_eol = "\r\n" if lines and lines[0].endswith("\r\n") else "\n"
    by_line = {e.line: e for e in edits}
    out: list[str] = []
    for number, raw in enumerate(lines, start=1):
        edit = by_line.get(number)
        if edit is None:
            out.append(raw)
            continue
        eol = raw[len(raw.rstrip("\r\n")) :]
        out.extend(f"{extra}{eol or default_eol}" for extra in edit.insert_before)
        out.append(edit.text + eol)
    return "".join(out)


def rebase_edits(current: str, edits: Sequence[Edit], originals: Mapping[int, str]) -> list[Edit]:
    """Move each edit to where its original line now is (closest exact match
    within ``REBASE_WINDOW`` lines). Inserted lines that already exist are
    dropped (e.g. ``import os`` added by an earlier patch). Raises
    :class:`RebaseConflict` if a line was changed or removed."""
    lines = current.splitlines()
    existing = set(lines)
    moved: list[Edit] = []
    used: set[int] = set()
    for edit in edits:
        original = originals.get(edit.line)
        if original is None:
            raise RebaseConflict(f"no original text for line {edit.line}")
        candidates = [
            n for n, text in enumerate(lines, start=1)
            if text == original and abs(n - edit.line) <= REBASE_WINDOW and n not in used
        ]
        if not candidates:
            raise RebaseConflict(f"line {edit.line} changed since the preview")
        target = min(candidates, key=lambda n: (abs(n - edit.line), n))
        used.add(target)
        inserts = tuple(x for x in edit.insert_before if x not in existing)
        moved.append(Edit(target, edit.text, inserts))
    return moved
