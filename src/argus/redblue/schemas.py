"""Data contracts of the Red -> Blue -> Analyst pipeline.

Every model is frozen and ``extra="forbid"``: a malformed agent answer fails
loudly. Text fields shown to the user (``evidence``, ``diff``) are always
secret-masked before a model is built; paths are relative to the scan root.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from argus.models import Severity
from argus.scan_warnings import ScanWarning

_FROZEN = ConfigDict(frozen=True, extra="forbid")


class RiskVector(StrEnum):
    SQL_INJECTION = "sql_injection"
    COMMAND_INJECTION = "command_injection"
    CODE_INJECTION = "code_injection"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    BROKEN_ACCESS_CONTROL = "broken_access_control"
    TLS_VERIFICATION_DISABLED = "tls_verification_disabled"
    DEBUG_ENABLED = "debug_enabled"
    HARDCODED_SECRET = "hardcoded_secret"
    INSECURE_CONFIG = "insecure_config"
    WEAK_CRYPTO = "weak_crypto"
    LOGIC_FLAW = "logic_flaw"


HypothesisSource = Literal["scanner", "red-heuristic", "red-llm"]


class AttackHypothesis(BaseModel):
    """Red Agent output: a *possible* risk at a precise location, not a verdict."""

    model_config = _FROZEN

    id: str = Field(pattern=r"^HYP-[0-9a-f]{12}$")
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")  # stable across runs and machines
    vector: RiskVector
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(max_length=2000)
    file_path: str = Field(min_length=1)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    evidence: str = Field(default="", max_length=1000)  # masked source lines
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    cwe: str | None = None
    source: HypothesisSource
    rule_id: str | None = None
    finding_id: str | None = None

    @model_validator(mode="after")
    def _lines(self) -> AttackHypothesis:
        if self.line_end < self.line_start:
            raise ValueError("line_end must be >= line_start")
        return self


PatchSource = Literal["blue-template", "blue-llm"]


class PatchProposal(BaseModel):
    """Blue Agent output: a minimal patch, as a preview only (nothing is written)."""

    model_config = _FROZEN

    id: str = Field(pattern=r"^PATCH-[0-9a-f]{12}$")
    hypothesis_id: str
    file_path: str
    diff: str  # unified diff, secret-masked: for review, never applied as text
    description: str = Field(max_length=2000)  # what the change protects against
    risks: list[str] = Field(default_factory=list)  # what it may break
    original_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    patched_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    lines_changed: int = Field(ge=1)
    source: PatchSource
    fix_id: str  # template name or "llm"


class VerdictKind(StrEnum):
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    NEEDS_REVIEW = "needs_review"


class PatchAssessment(StrEnum):
    ACCEPT = "accept"
    NEEDS_REVIEW = "needs_review"
    REJECT = "reject"
    NO_PATCH = "no_patch"


class AuditVerdict(BaseModel):
    """Analyst output for one hypothesis and its patch."""

    model_config = _FROZEN

    hypothesis_id: str
    verdict: VerdictKind
    confidence: float = Field(ge=0.0, le=1.0)
    reasons: list[str] = Field(default_factory=list)
    patch_id: str | None = None
    patch_assessment: PatchAssessment = PatchAssessment.NO_PATCH
    patch_reasons: list[str] = Field(default_factory=list)
    test_context: bool = False
    from_memory: bool = False


class AgentRunReport(BaseModel):
    """Everything one Red -> Blue -> Analyst run produced."""

    model_config = _FROZEN

    target_path: str  # folder name only, never an absolute server path
    hypotheses: list[AttackHypothesis] = Field(default_factory=list)
    patches: list[PatchProposal] = Field(default_factory=list)
    verdicts: list[AuditVerdict] = Field(default_factory=list)
    warnings: list[ScanWarning] = Field(default_factory=list)
    stats: dict[str, int] = Field(default_factory=dict)
    llm_enabled: bool = False
