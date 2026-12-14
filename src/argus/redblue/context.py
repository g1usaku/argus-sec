"""Shared helpers for the agents: bounded file reading, masking, ids, test context.

Agents only ever see files the collector accepted (so ignore lists, symlink
checks and size limits already apply) and never read anything else.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath

from argus.deterministic.reader import read_text
from argus.deterministic.rules import RulesConfig
from argus.models import FileItem
from argus.reporter import sanitize_text

MAX_EVIDENCE_CHARS = 600

_TEST_DIRS = frozenset(
    {"test", "tests", "__tests__", "spec", "specs", "fixtures", "fixture", "mocks", "mock",
     "__mocks__", "testdata", "examples", "example", "samples", "sample", "demo"}
)
_TEST_FILE = re.compile(
    r"(^test_.*\.py$|.*_test\.(py|go)$|.*\.(test|spec)\.[jt]sx?$|^conftest\.py$|.*[._-](mock|fake|stub|example|sample)\b.*)",
    re.IGNORECASE,
)


def is_test_context(relative_path: str) -> bool:
    """True for tests, fixtures, mocks and examples: findings there rarely matter in production."""
    path = PurePosixPath(relative_path)
    if any(part.lower() in _TEST_DIRS for part in path.parts[:-1]):
        return True
    return bool(_TEST_FILE.match(path.name))


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def short_id(prefix: str, *parts: object) -> str:
    digest = hashlib.sha256("\x1f".join(str(p) for p in parts).encode()).hexdigest()[:12]
    return f"{prefix}-{digest}"


def fingerprint(vector: str, rule: str | None, masked_line: str, file_path: str) -> str:
    """Stable id of "this kind of issue on this kind of line", independent of
    the machine and of line numbers, so experience carries over between runs.
    Built from masked text only: a raw secret never reaches the memory."""
    normalized = " ".join(masked_line.split())
    suffix = PurePosixPath(file_path).suffix.lower() or PurePosixPath(file_path).name.lower()
    return hashlib.sha256(f"{vector}|{rule or ''}|{suffix}|{normalized}".encode()).hexdigest()


@dataclass
class SourceFile:
    item: FileItem
    text: str

    @property
    def path(self) -> str:
        return self.item.relative_path

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()

    def line(self, number: int) -> str:
        lines = self.lines
        return lines[number - 1] if 1 <= number <= len(lines) else ""


class SourceIndex:
    """Lazily read, size-bounded view of the collected files."""

    def __init__(self, files: Sequence[FileItem], max_file_bytes: int, rules: RulesConfig) -> None:
        self._items = {f.relative_path: f for f in files}
        self._cache: dict[str, SourceFile | None] = {}
        self._max = max_file_bytes
        self.rules = rules

    def items(self) -> list[FileItem]:
        return list(self._items.values())

    def get(self, relative_path: str) -> SourceFile | None:
        if relative_path not in self._cache:
            item = self._items.get(relative_path)
            text = read_text(item, self._max) if item is not None else None
            self._cache[relative_path] = SourceFile(item, text) if item and text is not None else None
        return self._cache[relative_path]

    def mask(self, text: str) -> str:
        return sanitize_text(text, self.rules)

    def evidence(self, source: SourceFile, start: int, end: int) -> str:
        lines = source.lines[start - 1 : end]
        return self.mask("\n".join(lines))[:MAX_EVIDENCE_CHARS]
