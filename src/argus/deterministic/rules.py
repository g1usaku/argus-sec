"""Rule models and loading of ``config/rules.yaml``.

Patterns are compiled once at load time; an invalid regex, an unknown key or an
out-of-range value raises :class:`RulesConfigError` (fail closed, like limits).
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Self

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    ValidationError,
    field_validator,
    model_validator,
)

from argus.models import Severity

RULES_ENV_VAR = "ARGUS_RULES_PATH"
DEFAULT_RULES_PATH = Path(__file__).resolve().parents[3] / "config" / "rules.yaml"
MAX_RULES_FILE_BYTES = 256 * 1024
MAX_PATTERN_CHARS = 600

_STRICT = ConfigDict(frozen=True, extra="forbid")


class RulesConfigError(ValueError):
    """Raised when rules.yaml is missing, malformed or contains invalid rules."""


def _compile(pattern: str, field: str) -> re.Pattern[str]:
    if len(pattern) > MAX_PATTERN_CHARS:
        raise ValueError(f"{field} longer than {MAX_PATTERN_CHARS} characters")
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regex in {field}: {exc}") from exc


class ScanSettings(BaseModel):
    model_config = _STRICT

    max_line_chars: int = Field(default=1000, ge=80, le=10_000)
    max_findings_per_file: int = Field(default=50, ge=1, le=1000)
    max_block_lines: int = Field(default=100, ge=1, le=1000)


class EntropySettings(BaseModel):
    model_config = _STRICT

    threshold: float = Field(default=3.5, gt=0, le=8)
    min_length: int = Field(default=16, ge=4, le=1000)
    max_length: int = Field(default=200, ge=4, le=10_000)

    @model_validator(mode="after")
    def _check_range(self) -> Self:
        if self.max_length < self.min_length:
            raise ValueError("entropy.max_length must be >= entropy.min_length")
        return self


class SecretRule(BaseModel):
    model_config = _STRICT

    id: str = Field(min_length=1, pattern=r"^[a-z0-9][a-z0-9-]*$")
    title: str = Field(min_length=1)
    severity: Severity
    pattern: str
    end_pattern: str | None = None
    check_entropy: bool = False
    languages: frozenset[str] | None = None

    _regex: re.Pattern[str] = PrivateAttr()
    _end_regex: re.Pattern[str] | None = PrivateAttr(default=None)

    def model_post_init(self, __context: object) -> None:
        self._regex = _compile(self.pattern, f"secrets.rules[{self.id}].pattern")
        if "secret" not in self._regex.groupindex:
            raise ValueError(f"secret rule {self.id!r} must define (?P<secret>...)")
        if self.end_pattern is not None:
            self._end_regex = _compile(self.end_pattern, f"secrets.rules[{self.id}].end_pattern")

    @property
    def regex(self) -> re.Pattern[str]:
        return self._regex

    @property
    def end_regex(self) -> re.Pattern[str] | None:
        return self._end_regex


class SecretSettings(BaseModel):
    model_config = _STRICT

    entropy: EntropySettings = Field(default_factory=EntropySettings)
    placeholder_markers: tuple[str, ...] = ()
    reference_prefixes: tuple[str, ...] = ()
    rules: tuple[SecretRule, ...] = ()

    @field_validator("placeholder_markers", mode="before")
    @classmethod
    def _lower_markers(cls, value: object) -> object:
        if isinstance(value, (list, tuple)):
            return tuple(str(v).lower() for v in value if str(v))
        return value


class ConfigRule(BaseModel):
    model_config = _STRICT

    id: str = Field(min_length=1, pattern=r"^[a-z0-9][a-z0-9-]*$")
    title: str = Field(min_length=1)
    severity: Severity
    key_pattern: str
    value_pattern: str
    description: str = ""
    recommendation: str = ""

    _key_regex: re.Pattern[str] = PrivateAttr()
    _value_regex: re.Pattern[str] = PrivateAttr()

    def model_post_init(self, __context: object) -> None:
        self._key_regex = _compile(self.key_pattern, f"configs.rules[{self.id}].key_pattern")
        self._value_regex = _compile(
            self.value_pattern, f"configs.rules[{self.id}].value_pattern"
        )

    def matches(self, key: str, value: str) -> bool:
        return bool(self._key_regex.search(key)) and bool(self._value_regex.fullmatch(value))


class ConfigSettings(BaseModel):
    model_config = _STRICT

    file_extensions: frozenset[str] = frozenset()
    file_name_prefixes: frozenset[str] = frozenset()
    rules: tuple[ConfigRule, ...] = ()

    @field_validator("file_extensions", "file_name_prefixes", mode="before")
    @classmethod
    def _lower(cls, value: object) -> object:
        if isinstance(value, (list, tuple, set, frozenset)):
            return frozenset(str(v).strip().lower() for v in value if str(v).strip())
        return value

    def applies_to(self, file_name: str) -> bool:
        name = file_name.lower()
        return any(name.endswith(ext) for ext in self.file_extensions) or any(
            name.startswith(prefix) for prefix in self.file_name_prefixes
        )


class RulesConfig(BaseModel):
    model_config = _STRICT

    scan: ScanSettings = Field(default_factory=ScanSettings)
    secrets: SecretSettings = Field(default_factory=SecretSettings)
    configs: ConfigSettings = Field(default_factory=ConfigSettings)

    @model_validator(mode="after")
    def _unique_ids(self) -> Self:
        ids = [r.id for r in self.secrets.rules] + [r.id for r in self.configs.rules]
        duplicates = sorted({i for i in ids if ids.count(i) > 1})
        if duplicates:
            raise ValueError(f"duplicate rule ids: {duplicates}")
        return self


def load_rules(path: str | Path | None = None) -> RulesConfig:
    """Load rules from ``path``, ``$ARGUS_RULES_PATH`` or ``config/rules.yaml``.

    Unlike limits, there are no useful built-in rules, so a missing file is an
    error: silently scanning with zero rules would report a dangerous "all clear".
    Missing *sections* or *settings* fall back to defaults.
    """
    if path is None:
        env_path = os.environ.get(RULES_ENV_VAR)
        path = Path(env_path) if env_path else DEFAULT_RULES_PATH
    config_path = Path(path)

    if not config_path.is_file():
        raise RulesConfigError(f"rules file not found: {config_path}")
    if config_path.stat().st_size > MAX_RULES_FILE_BYTES:
        raise RulesConfigError(f"{config_path} is larger than {MAX_RULES_FILE_BYTES} bytes")

    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise RulesConfigError(f"cannot parse {config_path}: {exc}") from exc

    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise RulesConfigError(f"{config_path} must contain a mapping at top level")

    try:
        return RulesConfig.model_validate(raw)
    except (ValidationError, ValueError) as exc:
        raise RulesConfigError(f"invalid rules in {config_path}: {exc}") from exc
