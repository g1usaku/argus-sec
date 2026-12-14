"""Deterministic secret detection with masking.

Invariant: the raw secret value never leaves this module. ``Finding`` objects
carry only a masked value, a redacted snippet and rule-derived text; a final
leak check replaces any field that still contains the raw value.
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass

from argus.deterministic.reader import iter_lines, read_text
from argus.deterministic.rules import RulesConfig, SecretRule, SecretSettings
from argus.models import FileItem, Finding, FindingCategory, ScanLimits

FULL_MASK = "***MASKED***"
MIN_LEN_FOR_PARTIAL_MASK = 16  # shorter values are fully masked
MAX_SNIPPET_CHARS = 200

RECOMMENDATION = (
    "Treat this secret as compromised: revoke/rotate it at the provider, remove it "
    "from the code and git history, and load it at runtime from an environment "
    "variable or a secret manager."
)


@dataclass(frozen=True)
class SecretMatch:
    rule: SecretRule
    start: int
    end: int
    value: str


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #
def mask_secret(value: str) -> str:
    """``AKIAABCDEFGHIJKLMNOP`` -> ``AK***OP``; short values -> ``***MASKED***``.

    At most 4 characters are revealed and only for values of 16+ chars, so the
    revealed part is never more than 25% of the secret.
    """
    if len(value) < MIN_LEN_FOR_PARTIAL_MASK:
        return FULL_MASK
    return f"{value[:2]}***{value[-2:]}"


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length) for count in Counter(value).values()
    )


def is_placeholder(value: str, settings: SecretSettings) -> bool:
    lowered = value.lower()
    if any(lowered.startswith(prefix.lower()) for prefix in settings.reference_prefixes):
        return True
    return any(marker in lowered for marker in settings.placeholder_markers)


def passes_entropy(value: str, settings: SecretSettings) -> bool:
    entropy = settings.entropy
    if not entropy.min_length <= len(value) <= entropy.max_length:
        return False
    return shannon_entropy(value) >= entropy.threshold


def _overlaps(start: int, end: int, taken: list[tuple[int, int]]) -> bool:
    return any(start < t_end and t_start < end for t_start, t_end in taken)


def find_secrets_in_line(
    line: str, config: RulesConfig, language: str | None = None, *, filtered: bool = True
) -> list[SecretMatch]:
    """Return non-overlapping secret matches in one line.

    Rules are tried in file order, so specific rules win over generic ones.
    ``filtered=False`` skips placeholder/entropy filters (used for redaction,
    where being over-cautious is the safe choice).
    """
    if len(line) > config.scan.max_line_chars:
        return []
    settings = config.secrets
    matches: list[SecretMatch] = []
    taken: list[tuple[int, int]] = []
    for rule in settings.rules:
        if filtered and rule.languages is not None and language not in rule.languages:
            continue
        for match in rule.regex.finditer(line):
            value = match.group("secret")
            start, end = match.span("secret")
            if not value or _overlaps(start, end, taken):
                continue
            if filtered:
                if is_placeholder(value, settings):
                    continue
                if rule.check_entropy and not passes_entropy(value, settings):
                    continue
            taken.append((start, end))
            matches.append(SecretMatch(rule=rule, start=start, end=end, value=value))
    return sorted(matches, key=lambda m: m.start)


def redact_line(line: str, config: RulesConfig) -> str:
    """Mask every secret-looking value in ``line`` and cap its length.

    Overlong lines are never echoed: they cannot be checked, so they are dropped.
    """
    if len(line) > config.scan.max_line_chars:
        return "<line too long to display>"
    redacted = line
    for match in sorted(
        find_secrets_in_line(line, config, filtered=False), key=lambda m: -m.start
    ):
        redacted = redacted[: match.start] + mask_secret(match.value) + redacted[match.end :]
    redacted = redacted.strip()
    if len(redacted) > MAX_SNIPPET_CHARS:
        redacted = redacted[: MAX_SNIPPET_CHARS - 3] + "..."
    return redacted


def finding_id(prefix: str, *parts: object) -> str:
    """Stable id from location + rule. Never hashes the secret itself: a hash of
    a short secret could be brute-forced from the report."""
    digest = hashlib.sha256(":".join(map(str, parts)).encode()).hexdigest()[:12]
    return f"{prefix}-{digest}"


# --------------------------------------------------------------------------- #
# Scanning
# --------------------------------------------------------------------------- #
def _leak_safe(finding: Finding, raw: str) -> Finding:
    """Defence in depth: replace any text field that still contains ``raw``."""
    updates = {
        name: FULL_MASK
        for name in ("title", "description", "snippet", "masked_secret", "recommendation")
        if raw and raw in (getattr(finding, name) or "")
    }
    return finding.model_copy(update=updates) if updates else finding


def _find_block_end(
    lines: list[str], begin_index: int, rule: SecretRule, max_block_lines: int
) -> int:
    """Index of the line holding ``rule.end_regex`` (or ``begin_index``)."""
    assert rule.end_regex is not None
    stop = min(len(lines), begin_index + 1 + max_block_lines)
    for index in range(begin_index, stop):
        if rule.end_regex.search(lines[index]):
            return index
    return begin_index


def scan_file_for_secrets(
    item: FileItem, config: RulesConfig, limits: ScanLimits
) -> list[Finding]:
    text = read_text(item, limits.max_file_bytes)
    if text is None:
        return []
    lines = [line for _, line in iter_lines(text)]
    findings: list[Finding] = []
    skip_until = -1  # skip lines inside an already reported PEM block

    for index, line in enumerate(lines):
        if index <= skip_until:
            continue
        for match in find_secrets_in_line(line, config, item.language):
            rule = match.rule
            end_index = index
            raw = match.value
            masked = mask_secret(raw)
            if rule.end_regex is not None:
                end_index = _find_block_end(lines, index, rule, config.scan.max_block_lines)
                raw = "\n".join(lines[index + 1 : end_index]) or raw
                masked = FULL_MASK
                skip_until = end_index

            finding = Finding(
                id=finding_id("SEC", rule.id, item.relative_path, index + 1, match.start),
                category=FindingCategory.SECRET,
                severity=rule.severity,
                title=rule.title,
                description=(
                    f"{rule.title} detected in {item.relative_path} "
                    f"(rule {rule.id}). The value is masked in this report."
                ),
                file_path=item.relative_path,
                line_start=index + 1,
                line_end=end_index + 1,
                snippet=redact_line(line, config),
                masked_secret=masked,
                recommendation=RECOMMENDATION,
                rule_id=rule.id,
            )
            findings.append(_leak_safe(_leak_safe(finding, raw), match.value))
            if len(findings) >= config.scan.max_findings_per_file:
                return findings
    return findings


def scan_secrets(
    files: Iterable[FileItem], config: RulesConfig, limits: ScanLimits
) -> list[Finding]:
    findings: list[Finding] = []
    for item in files:
        findings.extend(scan_file_for_secrets(item, config, limits))
    return findings
