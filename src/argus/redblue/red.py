"""Red Agent: turns local code and configs into structured attack hypotheses.

Strictly static and local: the agent reads the files the collector accepted,
never executes them, never opens a network connection and never writes to
disk. Three sources, merged and de-duplicated by location and vector:

* ``scanner``       - findings of the deterministic secrets/config scanners;
* ``red-heuristic`` - line rules for dangerous code patterns (below);
* ``red-llm``       - optional: the Logic Auditor over secret-masked chunks,
                      within ``max_llm_chunks`` / ``max_llm_context_chars``.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from argus.models import Finding, FindingCategory, Severity
from argus.redblue.context import SourceIndex, fingerprint, short_id
from argus.redblue.schemas import AttackHypothesis, RiskVector

MAX_HYPOTHESES = 500

_PY = frozenset({"python"})
_JS = frozenset({"javascript", "typescript"})
_CODE = _PY | _JS | frozenset({"php", "ruby", "go", "java"})


@dataclass(frozen=True)
class HeuristicRule:
    id: str
    vector: RiskVector
    title: str
    description: str
    severity: Severity
    confidence: float
    pattern: re.Pattern[str]
    languages: frozenset[str]
    cwe: str | None = None
    unless: re.Pattern[str] | None = None  # a line matching this is fine


def _r(p: str) -> re.Pattern[str]:
    return re.compile(p)


HEURISTIC_RULES: tuple[HeuristicRule, ...] = (
    HeuristicRule(
        "sql-string-building", RiskVector.SQL_INJECTION, "SQL query built from strings",
        "A query passed to execute() is assembled with +, % or f-string formatting; "
        "attacker-controlled values could change the SQL statement.",
        Severity.HIGH, 0.8,
        _r(r"""\.(execute|executemany|raw|query)\(\s*(f["']|("[^"]*"|'[^']*')\s*(\+|%)|[^,)]*\.format\()"""),
        _CODE, "CWE-89",
    ),
    HeuristicRule(
        "subprocess-shell", RiskVector.COMMAND_INJECTION, "Shell command execution",
        "A command is run through a shell; interpolated input can inject extra commands.",
        Severity.HIGH, 0.6,
        _r(r"(subprocess\.\w+\(.*shell\s*=\s*True|\bos\.(system|popen)\(|child_process\.exec(Sync)?\()"),
        _PY | _JS, "CWE-78",
    ),
    HeuristicRule(
        "dynamic-eval", RiskVector.CODE_INJECTION, "Dynamic code evaluation",
        "eval/exec/new Function runs code built at runtime.",
        Severity.HIGH, 0.6, _r(r"(?<![\w.])(eval|exec)\(|new Function\("), _PY | _JS, "CWE-95",
        unless=_r(r"ast\.literal_eval\("),
    ),
    HeuristicRule(
        "unsafe-yaml-load", RiskVector.INSECURE_DESERIALIZATION, "yaml.load without a safe loader",
        "yaml.load can construct arbitrary Python objects from untrusted YAML.",
        Severity.HIGH, 0.85, _r(r"\byaml\.load\("), _PY, "CWE-502",
        unless=_r(r"Loader\s*=\s*(yaml\.)?(Safe|CSafe)Loader"),
    ),
    HeuristicRule(
        "pickle-load", RiskVector.INSECURE_DESERIALIZATION, "Unpickling data",
        "pickle/marshal can execute code while loading untrusted data.",
        Severity.HIGH, 0.6, _r(r"\b(pickle|cPickle|marshal|dill)\.loads?\("), _PY, "CWE-502",
    ),
    HeuristicRule(
        "requests-verify-false", RiskVector.TLS_VERIFICATION_DISABLED, "TLS verification disabled in code",
        "Certificate checks are switched off, enabling man-in-the-middle attacks.",
        Severity.HIGH, 0.9, _r(r"\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false"), _PY | _JS, "CWE-295",
    ),
    HeuristicRule(
        "weak-hash", RiskVector.WEAK_CRYPTO, "Weak hash function",
        "MD5/SHA-1 are broken for security purposes (passwords, signatures, tokens).",
        Severity.LOW, 0.4, _r(r"hashlib\.(md5|sha1)\(|createHash\(\s*['\"](md5|sha1)['\"]"), _PY | _JS, "CWE-327",
    ),
    HeuristicRule(
        "role-truthiness", RiskVector.BROKEN_ACCESS_CONTROL, "Authorization by truthiness of a role",
        "Access is granted when a role/permission field is merely present, not when it has the required value.",
        Severity.HIGH, 0.75, _r(r"""\bbool\(\s*\w+\.get\(\s*["'](role|roles|is_admin|admin|permission)["']\s*\)\s*\)"""),
        _PY, "CWE-285",
    ),
)

# Deterministic scanner rule -> vector (unknown config rules map to INSECURE_CONFIG).
_SCANNER_VECTORS: dict[str, RiskVector] = {
    "debug-enabled": RiskVector.DEBUG_ENABLED,
    "tls-verify-disabled": RiskVector.TLS_VERIFICATION_DISABLED,
}
_CWE_BY_VECTOR = {
    RiskVector.HARDCODED_SECRET: "CWE-798",
    RiskVector.DEBUG_ENABLED: "CWE-489",
    RiskVector.TLS_VERIFICATION_DISABLED: "CWE-295",
    RiskVector.INSECURE_CONFIG: "CWE-16",
}


@dataclass
class RedResult:
    hypotheses: list[AttackHypothesis] = field(default_factory=list)
    truncated: bool = False
    llm_findings: int = 0


def _make(
    index: SourceIndex,
    *,
    vector: RiskVector,
    rule_id: str | None,
    title: str,
    description: str,
    file_path: str,
    line_start: int,
    line_end: int,
    severity: Severity,
    confidence: float,
    source: str,
    cwe: str | None,
    finding_id: str | None = None,
) -> AttackHypothesis | None:
    src = index.get(file_path)
    evidence = index.evidence(src, line_start, line_end) if src else ""
    first = index.mask(src.line(line_start)) if src else title
    return AttackHypothesis(
        id=short_id("HYP", vector.value, rule_id, file_path, line_start, line_end),
        fingerprint=fingerprint(vector.value, rule_id, first, file_path),
        vector=vector,
        title=title,
        description=description,
        file_path=file_path,
        line_start=line_start,
        line_end=line_end,
        evidence=evidence,
        severity=severity,
        confidence=confidence,
        cwe=cwe,
        source=source,  # type: ignore[arg-type]
        rule_id=rule_id,
        finding_id=finding_id,
    )


def from_findings(findings: Sequence[Finding], index: SourceIndex) -> list[AttackHypothesis]:
    out = []
    for f in findings:
        if f.category is FindingCategory.SECRET:
            vector, source, conf = RiskVector.HARDCODED_SECRET, "scanner", 0.85
        elif f.category is FindingCategory.CONFIG:
            vector = _SCANNER_VECTORS.get(f.rule_id or "", RiskVector.INSECURE_CONFIG)
            source, conf = "scanner", 0.8
        else:  # logic findings come from the LLM auditor
            vector, source, conf = RiskVector.LOGIC_FLAW, "red-llm", 0.6 if not f.verified else 0.8
        hyp = _make(
            index, vector=vector, rule_id=f.rule_id, title=f.title, description=f.description,
            file_path=f.file_path, line_start=f.line_start, line_end=f.line_end,
            severity=f.severity, confidence=conf, source=source,
            cwe=_CWE_BY_VECTOR.get(vector), finding_id=f.id,
        )
        if hyp is not None:
            out.append(hyp)
    return out


def heuristic_hypotheses(index: SourceIndex) -> list[AttackHypothesis]:
    out = []
    for item in index.items():
        if item.language not in _CODE:
            continue
        src = index.get(item.relative_path)
        if src is None:
            continue
        for number, line in enumerate(src.lines, start=1):
            if len(line) > 2000:  # minified/generated: not worth guessing
                continue
            stripped = line.lstrip()
            if stripped.startswith(("#", "//", "*")):
                continue
            for rule in HEURISTIC_RULES:
                if item.language not in rule.languages or not rule.pattern.search(line):
                    continue
                if rule.unless is not None and rule.unless.search(line):
                    continue
                hyp = _make(
                    index, vector=rule.vector, rule_id=rule.id, title=rule.title,
                    description=rule.description, file_path=item.relative_path,
                    line_start=number, line_end=number, severity=rule.severity,
                    confidence=rule.confidence, source="red-heuristic", cwe=rule.cwe,
                )
                if hyp is not None:
                    out.append(hyp)
    return out


class RedAgent:
    def __init__(self, index: SourceIndex, *, max_hypotheses: int = MAX_HYPOTHESES) -> None:
        self.index = index
        self.max_hypotheses = max_hypotheses

    def run(self, scanner_findings: Sequence[Finding], llm_findings: Sequence[Finding] = ()) -> RedResult:
        candidates = (
            from_findings(scanner_findings, self.index)
            + heuristic_hypotheses(self.index)
            + from_findings(llm_findings, self.index)
        )
        result = RedResult(llm_findings=len(llm_findings))
        seen: set[tuple[str, int, str]] = set()
        for hyp in candidates:
            key = (hyp.file_path, hyp.line_start, hyp.vector.value)
            if key in seen:
                continue
            seen.add(key)
            if len(result.hypotheses) >= self.max_hypotheses:
                result.truncated = True
                break
            result.hypotheses.append(hyp)
        result.hypotheses.sort(key=lambda h: (-h.severity.rank, h.file_path, h.line_start, h.id))
        return result
