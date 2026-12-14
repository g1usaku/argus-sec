"""Deterministic scanners: secrets (with masking) and dangerous config settings."""

from __future__ import annotations

from collections.abc import Sequence

from argus.deterministic.configs import scan_configs
from argus.deterministic.rules import RulesConfig, RulesConfigError, load_rules
from argus.deterministic.secrets import mask_secret, scan_secrets
from argus.models import FileItem, Finding, ScanLimits

__all__ = [
    "RulesConfig",
    "RulesConfigError",
    "load_rules",
    "mask_secret",
    "run_deterministic",
    "scan_configs",
    "scan_secrets",
]


def run_deterministic(
    files: Sequence[FileItem], rules: RulesConfig, limits: ScanLimits
) -> list[Finding]:
    """Run both deterministic scanners; findings are ordered by file and line."""
    findings = scan_secrets(files, rules, limits) + scan_configs(files, rules, limits)
    return sorted(findings, key=lambda f: (f.file_path, f.line_start, f.category, f.id))
