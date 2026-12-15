"""Chunking & Context Builder.

Splits collected source files into ``CodeChunk``s that fit ``max_chunk_chars``
and keep exact 1-based line numbers, so LLM findings can be mapped back to the
file precisely.

Decisions:
* only source-code languages are chunked; configs, docs and data files are the
  deterministic scanners' job and would only burn tokens here;
* chunks are cut on line boundaries; when a chunk is full the cut moves back
  to the last blank line in its second half, so functions are rarely split;
* consecutive chunks overlap by ``overlap_lines`` (default 3) so a statement
  that straddles a boundary is visible with its context; duplicate findings
  from the overlap are removed later by the auditor;
* secrets are masked *before* code leaves the machine: the LLM never sees a
  raw credential, even one the deterministic scanner would report anyway;
* a line longer than ``max_line_chars`` (minified/generated code) is replaced
  by a placeholder that keeps its line number.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict, Field

from argus.deterministic.reader import iter_lines, read_text
from argus.deterministic.rules import RulesConfig
from argus.deterministic.secrets import find_secrets_in_line, mask_secret
from argus.models import FileItem, ScanLimits

CODE_LANGUAGES: frozenset[str] = frozenset(
    {
        "python", "javascript", "typescript", "go", "java", "kotlin", "ruby",
        "php", "rust", "c", "cpp", "csharp", "swift", "shell", "sql",
    }
)
DEFAULT_OVERLAP_LINES = 3
DEFAULT_MAX_LINE_CHARS = 1000
LONG_LINE_PLACEHOLDER = "<line omitted: {n} characters>"


class CodeChunk(BaseModel):
    """A contiguous, secret-masked slice of one source file."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    chunk_id: str
    file_path: str  # relative to the scan root, posix style
    language: str | None
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    lines: tuple[str, ...]

    @property
    def text(self) -> str:
        return "\n".join(self.lines)

    def line(self, number: int) -> str:
        """Text of absolute line ``number`` (must be inside the chunk)."""
        return self.lines[number - self.line_start]

    def contains(self, line_start: int, line_end: int) -> bool:
        return self.line_start <= line_start <= line_end <= self.line_end

    def numbered(self) -> str:
        """Code with right-aligned absolute line numbers, as sent to the LLM."""
        width = len(str(self.line_end))
        return "\n".join(
            f"{n:>{width}} | {line}"
            for n, line in enumerate(self.lines, start=self.line_start)
        )


def _mask_line(line: str, rules: RulesConfig | None) -> str:
    if rules is None:
        return line
    for match in sorted(find_secrets_in_line(line, rules, filtered=False), key=lambda m: -m.start):
        line = line[: match.start] + mask_secret(match.value) + line[match.end :]
    return line


def _prepare_lines(text: str, rules: RulesConfig | None, max_line_chars: int) -> list[str]:
    lines = []
    for _, line in iter_lines(text):
        if len(line) > max_line_chars:
            lines.append(LONG_LINE_PLACEHOLDER.format(n=len(line)))
        else:
            lines.append(_mask_line(line.rstrip(), rules))
    return lines


def _fit(line: str, budget: int) -> str:
    """A single line larger than the whole chunk budget is cut, never dropped."""
    return line if len(line) <= budget else line[: max(budget - 3, 0)] + "..."


def split_lines(
    lines: list[str], max_chunk_chars: int, overlap_lines: int = DEFAULT_OVERLAP_LINES
) -> list[tuple[int, list[str]]]:
    """Split ``lines`` into ``(first_line_number, chunk_lines)`` pieces whose
    ``"\\n".join`` never exceeds ``max_chunk_chars``."""
    lines = [_fit(line, max_chunk_chars) for line in lines]
    pieces: list[tuple[int, list[str]]] = []
    start = 0
    total = len(lines)
    while start < total:
        size = 0
        end = start
        while end < total:
            extra = len(lines[end]) + (1 if end > start else 0)
            if size + extra > max_chunk_chars:
                break
            size += extra
            end += 1
        if end < total:
            # Prefer to cut after a blank line in the second half of the chunk.
            midpoint = start + (end - start) // 2
            for candidate in range(end - 1, midpoint, -1):
                if not lines[candidate].strip():
                    end = candidate + 1
                    break
        pieces.append((start + 1, lines[start:end]))
        if end >= total:
            break
        # Overlap, but always make progress.
        start = max(end - overlap_lines, start + 1)
    return pieces


def _chunk_id(path: str, line_start: int, line_end: int) -> str:
    digest = hashlib.sha256(f"{path}:{line_start}:{line_end}".encode()).hexdigest()[:10]
    return f"CHK-{digest}"


def chunk_file(
    item: FileItem,
    limits: ScanLimits,
    rules: RulesConfig | None = None,
    *,
    overlap_lines: int = DEFAULT_OVERLAP_LINES,
) -> list[CodeChunk]:
    """Chunks for one file; empty list for non-code, empty or unreadable files."""
    if item.language not in CODE_LANGUAGES:
        return []
    text = read_text(item, limits.max_file_bytes)
    if text is None or not text.strip():
        return []
    max_line_chars = rules.scan.max_line_chars if rules else DEFAULT_MAX_LINE_CHARS
    lines = _prepare_lines(text, rules, max_line_chars)

    chunks = []
    for first, piece in split_lines(lines, limits.max_chunk_chars, overlap_lines):
        if not any(line.strip() for line in piece):
            continue
        last = first + len(piece) - 1
        chunks.append(
            CodeChunk(
                chunk_id=_chunk_id(item.relative_path, first, last),
                file_path=item.relative_path,
                language=item.language,
                line_start=first,
                line_end=last,
                lines=tuple(piece),
            )
        )
    return chunks


def chunk_chars(chunks: Iterable[CodeChunk]) -> int:
    """Characters of code in ``chunks`` (what the LLM budget counts)."""
    return sum(len("\n".join(c.lines)) for c in chunks)


def chunk_files(
    files: Iterable[FileItem],
    limits: ScanLimits,
    rules: RulesConfig | None = None,
    *,
    overlap_lines: int = DEFAULT_OVERLAP_LINES,
) -> list[CodeChunk]:
    """Chunks for all files, capped at ``limits.max_llm_chunks`` chunks and
    ``limits.max_llm_context_chars`` characters in total (token budget)."""
    chunks: list[CodeChunk] = []
    used = 0
    for item in files:
        for chunk in chunk_file(item, limits, rules, overlap_lines=overlap_lines):
            size = len("\n".join(chunk.lines))
            if len(chunks) >= limits.max_llm_chunks or used + size > limits.max_llm_context_chars:
                return chunks
            chunks.append(chunk)
            used += size
    return chunks


def context_limit_reached(chunks: list[CodeChunk], limits: ScanLimits) -> bool:
    """Heuristic flag for reports: the budget is (almost) spent."""
    return (
        len(chunks) >= limits.max_llm_chunks
        or chunk_chars(chunks) + limits.max_chunk_chars > limits.max_llm_context_chars
    )
