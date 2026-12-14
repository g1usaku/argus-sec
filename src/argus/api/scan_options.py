"""Per-request scan options shared by ``POST /scans`` and the agent runs:
limits that may only tighten the server's, and extra filter patterns."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator

from argus.api.paths import ApiError
from argus.models import ScanLimits, clean_glob

MAX_REQUEST_GLOBS = 50


class LimitOverrides(BaseModel):
    """Per-request limits. Each value must be <= the server's own limit."""

    model_config = ConfigDict(extra="forbid")

    max_files: int | None = Field(default=None, gt=0)
    max_file_bytes: int | None = Field(default=None, gt=0)
    max_depth: int | None = Field(default=None, ge=0)
    max_llm_chunks: int | None = Field(default=None, gt=0)
    max_total_bytes: int | None = Field(default=None, gt=0)
    max_llm_context_chars: int | None = Field(default=None, gt=0)


class ScanFilters(BaseModel):
    """Per-request filters, added to the server's ``exclude_globs`` / ``include_globs``.

    ``include`` re-admits paths the name/extension/pattern filters would skip;
    it never lifts symlink, binary, size, depth or count limits.
    """

    model_config = ConfigDict(extra="forbid")

    exclude: list[str] = Field(default_factory=list, max_length=MAX_REQUEST_GLOBS)
    include: list[str] = Field(default_factory=list, max_length=MAX_REQUEST_GLOBS)

    @field_validator("exclude", "include")
    @classmethod
    def _clean(cls, value: list[str]) -> list[str]:
        return [clean_glob(v) for v in value]


def apply_filters(base: ScanLimits, filters: ScanFilters | None) -> ScanLimits:
    if filters is None or not (filters.exclude or filters.include):
        return base
    return base.model_copy(
        update={
            "exclude_globs": base.exclude_globs | frozenset(filters.exclude),
            "include_globs": base.include_globs | frozenset(filters.include),
        }
    )


def apply_overrides(base: ScanLimits, overrides: LimitOverrides | None) -> ScanLimits:
    if overrides is None:
        return base
    updates = overrides.model_dump(exclude_none=True)
    for name, value in updates.items():
        if value > getattr(base, name):
            raise ApiError(400, f"limits.{name} may not exceed the server limit ({getattr(base, name)})")
    return base.model_copy(update=updates)


