"""Deterministic detection of dangerous settings in configuration files.

Instead of one regex per syntax, every config line is normalised into
``(line, dotted.key.path, value)`` entries by a small tolerant parser that
understands the common shapes of .env, YAML, JSON, TOML and INI files:

    DEBUG=True                     -> ("debug", "True")
    cors:\n  allowed_origins: ["*"] -> ("cors.allowed_origins", "*")
    allowed_hosts:\n  - "*"        -> ("allowed_hosts", "*")
    [server]\nhost = 0.0.0.0       -> ("server.host", "0.0.0.0")

Rules then match a key regex and a value regex, which keeps rules.yaml short
and the same rule works for every format. The parser is line-based on purpose:
it keeps exact line numbers and never executes or fully parses untrusted input.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from argus.deterministic.reader import iter_lines, read_text
from argus.deterministic.rules import RulesConfig
from argus.deterministic.secrets import finding_id, redact_line
from argus.models import FileItem, Finding, FindingCategory, ScanLimits

_SECTION = re.compile(r"^\[\[?\s{0,5}(?P<name>[A-Za-z0-9_.\- ]{1,100}?)\s{0,5}\]\]?$")
_KEY_VALUE = re.compile(
    r"""^(?:export\s{1,5})?["']?(?P<key>[A-Za-z_][\w.\-]{0,100})["']?\s{0,5}(?:=|:(?!//))\s{0,5}(?P<value>.*)$"""
)
_LIST_ITEM = re.compile(r"^-\s{1,10}(?P<value>.*)$")
_BARE_SCALAR = re.compile(r"""^(?P<value>"[^"]{0,500}"|'[^']{0,500}'|[\w.*:/-]{1,200}),?$""")
_COMMENT_PREFIXES = ("#", ";", "//")
_BLOCK_OPENERS = {"", "{", "[", "|", ">", "|-", ">-"}


@dataclass(frozen=True)
class ConfigEntry:
    line: int
    key: str
    value: str


def _clean_scalar(value: str) -> str:
    value = value.strip().rstrip(",").strip()
    if value[:1] in {'"', "'"}:
        quote = value[0]
        closing = value.find(quote, 1)
        return value[1:closing] if closing != -1 else value[1:]
    for marker in (" #", " ;", " //"):
        cut = value.find(marker)
        if cut != -1:
            value = value[:cut]
    return value.strip()


def _split_values(value: str) -> list[str]:
    value = value.strip().rstrip(",").strip()
    if value.startswith("[") and value.endswith("]"):
        return [_clean_scalar(part) for part in value[1:-1].split(",") if part.strip()]
    return [_clean_scalar(value)]


def iter_config_entries(lines: Iterable[tuple[int, str]], max_line_chars: int) -> Iterator[ConfigEntry]:
    """Yield normalised key/value entries from config-file lines."""
    stack: list[tuple[int, str]] = []  # (indent, key) of open blocks
    section: list[str] = []

    for number, raw in lines:
        if len(raw) > max_line_chars:
            continue
        stripped = raw.strip()
        if not stripped or stripped.startswith(_COMMENT_PREFIXES):
            continue
        if stripped in {"}", "]", "},", "],", "{", "["}:
            continue
        indent = len(raw) - len(raw.lstrip())

        if (section_match := _SECTION.match(stripped)) and "=" not in stripped:
            section = section_match.group("name").strip().split(".")
            stack.clear()
            continue

        if item := _LIST_ITEM.match(stripped):
            while stack and stack[-1][0] > indent:
                stack.pop()
            key = ".".join([*section, *(k for _, k in stack)])
            for value in _split_values(item.group("value")):
                yield ConfigEntry(number, key, value)
            continue

        if kv := _KEY_VALUE.match(stripped):
            while stack and stack[-1][0] >= indent:
                stack.pop()
            name, value = kv.group("key"), kv.group("value").strip()
            if value.rstrip(",") in _BLOCK_OPENERS:
                stack.append((indent, name))
                continue
            key = ".".join([*section, *(k for _, k in stack), name])
            for single in _split_values(value):
                yield ConfigEntry(number, key, single)
            continue

        if bare := _BARE_SCALAR.match(stripped):  # element of a multi-line JSON array
            while stack and stack[-1][0] >= indent:
                stack.pop()
            key = ".".join([*section, *(k for _, k in stack)])
            yield ConfigEntry(number, key, _clean_scalar(bare.group("value")))


def scan_config_file(item: FileItem, config: RulesConfig, limits: ScanLimits) -> list[Finding]:
    text = read_text(item, limits.max_file_bytes)
    if text is None:
        return []
    lines = list(iter_lines(text))
    line_text = dict(lines)
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()

    for entry in iter_config_entries(lines, config.scan.max_line_chars):
        for rule in config.configs.rules:
            if (rule.id, entry.line) in seen or not rule.matches(entry.key, entry.value):
                continue
            seen.add((rule.id, entry.line))
            findings.append(
                Finding(
                    id=finding_id("CFG", rule.id, item.relative_path, entry.line),
                    category=FindingCategory.CONFIG,
                    severity=rule.severity,
                    title=rule.title,
                    description=f"{rule.description} (key: {entry.key})".strip(),
                    file_path=item.relative_path,
                    line_start=entry.line,
                    line_end=entry.line,
                    snippet=redact_line(line_text[entry.line], config),
                    recommendation=rule.recommendation,
                    rule_id=rule.id,
                )
            )
            if len(findings) >= config.scan.max_findings_per_file:
                return findings
    return findings


def scan_configs(
    files: Iterable[FileItem], config: RulesConfig, limits: ScanLimits
) -> list[Finding]:
    findings: list[Finding] = []
    for item in files:
        if config.configs.applies_to(item.path.name):
            findings.extend(scan_config_file(item, config, limits))
    return findings
