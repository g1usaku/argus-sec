"""Human-readable warnings when limits or filters cut a run short.

Built from the report's ``stats`` (the single source of truth), so the CLI,
``POST /scans``, the agent pipeline and the web panel all say the same thing.
A warning means "the result is incomplete", never "the scan failed".
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Literal

from pydantic import BaseModel, ConfigDict

from argus.models import ScanLimits


class ScanWarning(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    code: str
    level: Literal["info", "warning"] = "warning"
    message: str
    count: int = 0
    limit: int | None = None


def build_warnings(stats: Mapping[str, int], limits: ScanLimits) -> list[ScanWarning]:
    out: list[ScanWarning] = []

    def add(code: str, count: int, message: str, limit: int | None = None, level: str = "warning") -> None:
        if count:
            out.append(ScanWarning(code=code, level=level, message=message, count=count, limit=limit))  # type: ignore[arg-type]

    add(
        "max_files_exceeded",
        stats.get("skipped_max_files_exceeded", 0),
        f"File limit reached: only the first {limits.max_files} files were scanned.",
        limits.max_files,
    )
    add(
        "max_total_bytes_exceeded",
        stats.get("skipped_max_total_bytes_exceeded", 0),
        f"Total size limit reached ({limits.max_total_bytes} bytes): remaining files were not scanned.",
        limits.max_total_bytes,
    )
    add(
        "file_too_large",
        stats.get("skipped_file_too_large", 0),
        f"Files larger than {limits.max_file_bytes} bytes were skipped.",
        limits.max_file_bytes,
    )
    add(
        "max_depth_exceeded",
        stats.get("skipped_max_depth_exceeded", 0),
        f"Folders deeper than {limits.max_depth} levels were skipped.",
        limits.max_depth,
    )
    add(
        "unreadable",
        stats.get("skipped_unreadable", 0),
        "Some files could not be read (permissions or I/O errors).",
    )
    if stats.get("llm_chunk_limit_reached") or stats.get("llm_context_limit_reached"):
        out.append(
            ScanWarning(
                code="llm_context_limit",
                message=(
                    "LLM budget reached: only part of the code was sent to the agents "
                    f"(max {limits.max_llm_chunks} chunks / {limits.max_llm_context_chars} characters)."
                ),
                count=stats.get("llm_chunks", 0),
                limit=limits.max_llm_context_chars,
            )
        )
    # Filters working as intended are information, not a problem.
    filtered = sum(
        stats.get(f"skipped_{r}", 0)
        for r in ("ignored_dir", "ignored_extension", "excluded_pattern", "binary_file")
    )
    add("filtered", filtered, "Ignored folders, binary/media files and excluded patterns were skipped.", level="info")
    return out
