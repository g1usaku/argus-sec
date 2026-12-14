"""Core data models shared by every ARGUS component.

All models are immutable pydantic models with ``extra="forbid"`` so that a typo
in a config file or a malformed agent response fails loudly instead of being
silently ignored.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_FROZEN = ConfigDict(frozen=True, extra="forbid")

DEFAULT_IGNORED_DIRS: tuple[str, ...] = (
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".idea",
    ".vscode",
)

DEFAULT_IGNORED_EXTENSIONS: tuple[str, ...] = (
    ".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".a", ".class", ".jar",
    ".pyc", ".pyo", ".wasm",
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar",
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tiff", ".psd",
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
    ".mp3", ".mp4", ".mov", ".avi", ".pdf",
    ".sqlite", ".db",
    ".min.js", ".min.css", ".map",
    ".lock", "-lock.json", "-lock.yaml",
    ".argus.json", ".argus.md",
)


class ScanLimits(BaseModel):
    """Hard safety limits for a scan. Upper bounds keep a laptop responsive
    even if someone edits limits.yaml carelessly."""

    model_config = _FROZEN

    max_file_bytes: int = Field(default=524_288, gt=0, le=10 * 1024 * 1024)
    max_depth: int = Field(default=20, ge=0, le=100)
    max_files: int = Field(default=2000, gt=0, le=100_000)
    max_concurrent_llm_requests: int = Field(default=2, gt=0, le=8)
    max_chunk_chars: int = Field(default=4000, ge=200, le=32_000)
    max_llm_chunks: int = Field(default=200, ge=1, le=10_000)
    ignored_dirs: frozenset[str] = Field(default=frozenset(DEFAULT_IGNORED_DIRS))
    ignored_extensions: frozenset[str] = Field(
        default=frozenset(DEFAULT_IGNORED_EXTENSIONS)
    )

    @field_validator("ignored_dirs", mode="before")
    @classmethod
    def _clean_dirs(cls, value: object) -> object:
        if isinstance(value, (list, tuple, set, frozenset)):
            cleaned = {str(v).strip().strip("/\\") for v in value}
            if "" in cleaned:
                raise ValueError("ignored_dirs must not contain empty names")
            return frozenset(cleaned)
        return value

    @field_validator("ignored_extensions", mode="before")
    @classmethod
    def _clean_extensions(cls, value: object) -> object:
        if isinstance(value, (list, tuple, set, frozenset)):
            cleaned = {str(v).strip().lower() for v in value}
            if "" in cleaned:
                raise ValueError("ignored_extensions must not contain empty values")
            # "png" -> ".png"; keep explicit "-lock.json"-style suffixes as is.
            return frozenset(v if v[0] in ".-_" else f".{v}" for v in cleaned)
        return value


class SkipReason(StrEnum):
    """Why the collector did not hand a path over to the scanners."""

    IGNORED_DIR = "ignored_dir"
    IGNORED_EXTENSION = "ignored_extension"
    BINARY_FILE = "binary_file"
    FILE_TOO_LARGE = "file_too_large"
    MAX_DEPTH_EXCEEDED = "max_depth_exceeded"
    MAX_FILES_EXCEEDED = "max_files_exceeded"
    SYMLINK = "symlink"
    NOT_REGULAR_FILE = "not_regular_file"
    UNREADABLE = "unreadable"


class FileItem(BaseModel):
    """A file accepted for scanning."""

    model_config = _FROZEN

    path: Path
    relative_path: str
    size_bytes: int = Field(ge=0)
    extension: str
    language: str | None = None


class SkippedFile(BaseModel):
    """A file or directory excluded from scanning, with a machine-readable reason."""

    model_config = _FROZEN

    relative_path: str
    reason: SkipReason
    detail: str | None = None


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Higher is more severe: critical=4 ... info=0."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class FindingCategory(StrEnum):
    SECRET = "secret"
    CONFIG = "config"
    LOGIC = "logic"


class Finding(BaseModel):
    """A single security finding. ``snippet`` and ``masked_secret`` must never
    contain a raw secret value: masking happens before a Finding is built."""

    model_config = _FROZEN

    id: str = Field(min_length=1)
    category: FindingCategory
    severity: Severity
    title: str = Field(min_length=1)
    description: str
    file_path: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    snippet: str = ""
    masked_secret: str | None = None
    verified: bool = False
    recommendation: str = ""
    rule_id: str | None = None

    @model_validator(mode="after")
    def _check_line_range(self) -> Self:
        if self.line_end < self.line_start:
            raise ValueError("line_end must be >= line_start")
        return self


class ScanReport(BaseModel):
    """Aggregated result of one scan run."""

    model_config = _FROZEN

    target_path: str
    collected_files: list[FileItem] = Field(default_factory=list)
    skipped_files: list[SkippedFile] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    stats: dict[str, int] = Field(default_factory=dict)
    generated_at: datetime | None = None
    tool_version: str | None = None
