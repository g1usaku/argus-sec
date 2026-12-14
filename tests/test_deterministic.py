"""Stage 2 tests: rules loading, secret detection/masking and config checks.

Provider-shaped tokens are generated at test time from a seeded RNG and string
concatenation, so no realistic key ever lives in the repository (and GitHub
push protection has nothing to flag).
"""

from __future__ import annotations

import json
import random
import time
from pathlib import Path

import pytest

from argus.collector import collect_files
from argus.deterministic import run_deterministic
from argus.deterministic.configs import iter_config_entries, scan_configs
from argus.deterministic.rules import (
    DEFAULT_RULES_PATH,
    RulesConfig,
    RulesConfigError,
    load_rules,
)
from argus.deterministic.secrets import (
    FULL_MASK,
    find_secrets_in_line,
    mask_secret,
    redact_line,
    scan_secrets,
    shannon_entropy,
)
from argus.models import FileItem, Finding, FindingCategory, ScanLimits, Severity

# No e/u/x in either case: generated values can never contain placeholder
# markers such as "test", "example", "dummy" or "xxxx".
SAFE_ALPHABET = "ABCDFGHJKLMNPQRSTVWYZabcdfghjkmnpqrstvwyz0123456789"
_rng = random.Random(1337)


def synthetic(length: int, alphabet: str = SAFE_ALPHABET) -> str:
    return "".join(_rng.choice(alphabet) for _ in range(length))


UPPER_DIGITS = "ABCDFGHJKLMNPQRSTVWYZ234567"

# Built from fragments so the source file itself never contains a full token.
TOKENS: dict[str, str] = {
    "aws-access-key-id": "AK" + "IA" + synthetic(16, UPPER_DIGITS),
    "aws-secret-access-key": synthetic(40),
    "github-token": "gh" + "p_" + synthetic(36),
    "gitlab-token": "gl" + "pat-" + synthetic(20),
    "slack-token": "xo" + "xb-" + synthetic(12, "0123456789") + "-" + synthetic(24),
    "stripe-live-key": "sk" + "_live_" + synthetic(24),
    "jwt": "ey" + "J" + synthetic(20) + ".ey" + "J" + synthetic(30) + "." + synthetic(25),
    "bearer-token": synthetic(40),
    "generic-secret-assignment": synthetic(32),
    "password-assignment": synthetic(12),
}

SOURCE_LINES: dict[str, str] = {
    "aws-access-key-id": f'AWS_ID = "{TOKENS["aws-access-key-id"]}"',
    "aws-secret-access-key": f'aws_secret_access_key = "{TOKENS["aws-secret-access-key"]}"',
    "github-token": f'GH = "{TOKENS["github-token"]}"',
    "gitlab-token": f'GL = "{TOKENS["gitlab-token"]}"',
    "slack-token": f'SLACK = "{TOKENS["slack-token"]}"',
    "stripe-live-key": f'STRIPE = "{TOKENS["stripe-live-key"]}"',
    "jwt": f'SESSION = "{TOKENS["jwt"]}"',
    "bearer-token": f'headers = {{"Authorization": "Bearer {TOKENS["bearer-token"]}"}}',
    "generic-secret-assignment": f'client_secret = "{TOKENS["generic-secret-assignment"]}"',
    "password-assignment": f'db_password = "{TOKENS["password-assignment"]}"',
}

PEM_BODY = [synthetic(64) for _ in range(3)]
PEM_LINES = [
    "-----" + "BEGIN RSA PRIVATE KEY" + "-----",
    *PEM_BODY,
    "-----" + "END RSA PRIVATE KEY" + "-----",
]


@pytest.fixture(scope="module")
def rules() -> RulesConfig:
    return load_rules(DEFAULT_RULES_PATH)


def make_item(root: Path, name: str, content: str, language: str | None = None) -> FileItem:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return FileItem(
        path=path,
        relative_path=name,
        size_bytes=path.stat().st_size,
        extension=path.suffix.lower(),
        language=language,
    )


def assert_no_leak(findings: list[Finding], raw_values: list[str]) -> None:
    dumped = json.dumps([f.model_dump(mode="json") for f in findings])
    for raw in raw_values:
        assert raw not in dumped, "raw secret leaked into a Finding"


# --------------------------------------------------------------------------- #
# Rules loading
# --------------------------------------------------------------------------- #
def test_default_rules_load(rules: RulesConfig) -> None:
    secret_ids = {r.id for r in rules.secrets.rules}
    config_ids = {r.id for r in rules.configs.rules}
    assert set(TOKENS) | {"private-key"} <= secret_ids
    assert {
        "debug-enabled",
        "wildcard-bind",
        "cors-wildcard",
        "tls-verify-disabled",
        "insecure-cookie",
    } <= config_ids
    assert {"example", "changeme", "dummy", "test", "xxxx", "your_"} <= set(
        rules.secrets.placeholder_markers
    )
    assert ".env" in rules.configs.file_extensions


def test_rules_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(
        "secrets:\n"
        "  rules:\n"
        "    - id: only-rule\n"
        "      title: Only rule\n"
        "      severity: low\n"
        "      pattern: 'ZZ(?P<secret>[0-9]{4})'\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("ARGUS_RULES_PATH", str(cfg))
    loaded = load_rules()
    assert [r.id for r in loaded.secrets.rules] == ["only-rule"]
    # Sections that are not in the file keep their defaults.
    assert loaded.scan.max_line_chars == 1000
    assert loaded.secrets.entropy.threshold == 3.5


def test_missing_rules_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(RulesConfigError, match="not found"):
        load_rules(tmp_path / "missing.yaml")


_RULE = "    - id: r1\n      title: R\n      severity: high\n"


@pytest.mark.parametrize(
    "content",
    [
        pytest.param("secrets: [unclosed\n", id="broken-yaml"),
        pytest.param("- a\n- b\n", id="top-level-list"),
        pytest.param("unknown_section: {}\n", id="unknown-top-key"),
        pytest.param("scan:\n  max_line_chars: 5\n", id="value-out-of-range"),
        pytest.param(
            "secrets:\n  entropy:\n    min_length: 50\n    max_length: 10\n",
            id="entropy-range",
        ),
        pytest.param(
            "secrets:\n  rules:\n" + _RULE + "      pattern: '(?P<secret>[a-'\n",
            id="bad-regex",
        ),
        pytest.param(
            "secrets:\n  rules:\n" + _RULE + "      pattern: 'abc'\n",
            id="missing-secret-group",
        ),
        pytest.param(
            "secrets:\n  rules:\n" + _RULE + "      pattern: '(?P<secret>a)'\n      typo: 1\n",
            id="unknown-rule-key",
        ),
        pytest.param(
            "secrets:\n  rules:\n    - id: r1\n      title: R\n      severity: urgent\n"
            "      pattern: '(?P<secret>a)'\n",
            id="bad-severity",
        ),
        pytest.param(
            "secrets:\n  rules:\n"
            + _RULE + "      pattern: '(?P<secret>a)'\n"
            + _RULE + "      pattern: '(?P<secret>b)'\n",
            id="duplicate-ids",
        ),
    ],
)
def test_invalid_rules_fail_closed(tmp_path: Path, content: str) -> None:
    cfg = tmp_path / "rules.yaml"
    cfg.write_text(content, encoding="utf-8")
    with pytest.raises(RulesConfigError):
        load_rules(cfg)


# --------------------------------------------------------------------------- #
# Masking and entropy
# --------------------------------------------------------------------------- #
def test_mask_secret_shapes() -> None:
    assert mask_secret("short") == FULL_MASK
    assert mask_secret("fifteen-chars!!") == FULL_MASK
    value = "AbCdEfGhIjKlMnOpQr"
    assert mask_secret(value) == "Ab***Qr"


@pytest.mark.parametrize("length", [16, 20, 40, 200])
def test_mask_reveals_at_most_a_quarter(length: int) -> None:
    value = synthetic(length)
    masked = mask_secret(value)
    revealed = len(masked.replace("***", ""))
    assert revealed <= length // 4
    assert value not in masked


def test_entropy() -> None:
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaaaaaaaaaaaaaa") == 0
    assert shannon_entropy(synthetic(32)) > 4.0


# --------------------------------------------------------------------------- #
# Secret detection
# --------------------------------------------------------------------------- #
def test_each_secret_rule_detected_on_exact_line(tmp_path: Path, rules: RulesConfig) -> None:
    body = ["# header", ""]
    expected: dict[str, int] = {}
    for rule_id, line in SOURCE_LINES.items():
        body.append(line)
        expected[rule_id] = len(body)
        body.append("")
    item = make_item(tmp_path, "settings.py", "\n".join(body) + "\n", "python")

    findings = scan_secrets([item], rules, ScanLimits())
    found = {f.rule_id: f for f in findings}

    assert set(found) == set(SOURCE_LINES)
    for rule_id, line_no in expected.items():
        f = found[rule_id]
        assert f.category is FindingCategory.SECRET
        assert (f.line_start, f.line_end) == (line_no, line_no)
        assert f.masked_secret == mask_secret(TOKENS[rule_id])
        assert f.masked_secret in f.snippet
        assert "rotate" in f.recommendation
    assert found["aws-access-key-id"].severity is Severity.CRITICAL
    assert_no_leak(findings, list(TOKENS.values()))


def test_private_key_block_spans_lines(tmp_path: Path, rules: RulesConfig) -> None:
    content = "intro\n" + "\n".join(PEM_LINES) + "\noutro\n"
    item = make_item(tmp_path, "id_rsa.txt", content)
    findings = scan_secrets([item], rules, ScanLimits())

    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "private-key"
    assert (f.line_start, f.line_end) == (2, 2 + len(PEM_BODY) + 1)
    assert f.masked_secret == FULL_MASK
    assert_no_leak(findings, PEM_BODY)


def test_specific_rule_wins_over_generic(rules: RulesConfig) -> None:
    line = f'github_token = "{TOKENS["github-token"]}"'
    matches = find_secrets_in_line(line, rules, "python")
    assert [m.rule.id for m in matches] == ["github-token"]


@pytest.mark.parametrize(
    "line",
    [
        'AWS_ID = "AK' + 'IAIOSFODNN7EXAMPLE"',  # AWS documentation example key
        'api_key = "your_api_key_goes_here_123"',
        'client_secret = "changeme-changeme-changeme"',
        'auth_token = "xxxxxxxxxxxxxxxxxxxxxxxx"',
        'password = "dummy-password"',
        'secret = "${APP_SECRET}"',
        'api_key = "{{ vault_api_key }}"',
        "api_key = os.environ['API_KEY']",
        'stripe = "sk' + '_live_TESTTESTTESTTESTTESTTEST"',
    ],
)
def test_placeholders_and_references_ignored(line: str, rules: RulesConfig) -> None:
    assert find_secrets_in_line(line, rules, "python") == []


@pytest.mark.parametrize(
    "line",
    [
        'api_key = "aaaaaaaaaaaaaaaaaaaaaaaa"',  # long but zero entropy
        'token = "abcabcabcabcabcabc"',  # low entropy
        'client_secret = "Zk3pQ9"',  # high entropy but too short for generic rule
        "token = get_token_from_vault()",
    ],
)
def test_low_entropy_generic_values_ignored(line: str, rules: RulesConfig) -> None:
    assert find_secrets_in_line(line, rules, "python") == []


def test_unquoted_secret_only_in_config_formats(rules: RulesConfig) -> None:
    value = TOKENS["generic-secret-assignment"]
    for language in ("dotenv", "yaml", "ini"):
        line = f"api_token: {value}" if language == "yaml" else f"API_TOKEN={value}"
        ids = [m.rule.id for m in find_secrets_in_line(line, rules, language)]
        assert ids == ["generic-secret-unquoted"], language
    # In code an unquoted right-hand side is an expression, not a literal.
    assert find_secrets_in_line(f"api_token = {value}", rules, "python") == []


def test_password_env_rule_only_for_dotenv(rules: RulesConfig) -> None:
    line = "DB_PASSWORD=" + TOKENS["password-assignment"]
    assert [m.rule.id for m in find_secrets_in_line(line, rules, "dotenv")] == [
        "password-env-assignment"
    ]
    assert find_secrets_in_line(line, rules, "python") == []


def test_redact_line_masks_every_secret(rules: RulesConfig) -> None:
    a, b = TOKENS["github-token"], TOKENS["stripe-live-key"]
    redacted = redact_line(f'keys = ["{a}", "{b}"]', rules)
    assert a not in redacted and b not in redacted
    assert mask_secret(a) in redacted and mask_secret(b) in redacted


def test_overlong_lines_are_not_scanned_or_echoed(tmp_path: Path, rules: RulesConfig) -> None:
    padding = "x = 1; " * 200  # > max_line_chars
    line = padding + SOURCE_LINES["github-token"]
    item = make_item(tmp_path, "min.js", line + "\n")
    assert scan_secrets([item], rules, ScanLimits()) == []
    assert TOKENS["github-token"] not in redact_line(line, rules)


def test_regexes_are_fast_on_adversarial_lines(rules: RulesConfig) -> None:
    """ReDoS smoke test: worst-case-ish inputs at max line length stay fast."""
    n = rules.scan.max_line_chars
    adversarial = [
        "a" * n,
        "secret" * (n // 6),
        "password_" + "a" * (n - 20) + "=",
        "eyJ" + "A" * (n // 2) + ".eyJ" + "B" * (n // 2 - 10),
        "bearer " + "=" * (n - 10),
        "-" * n,
        '"' + "'" * (n - 2) + '"',
    ]
    start = time.perf_counter()
    for line in adversarial:
        find_secrets_in_line(line[:n], rules, "dotenv", filtered=False)
    assert time.perf_counter() - start < 1.0


def test_findings_per_file_are_capped(tmp_path: Path) -> None:
    capped = load_rules(DEFAULT_RULES_PATH).model_copy(deep=True)
    capped = capped.model_copy(update={"scan": capped.scan.model_copy(update={"max_findings_per_file": 3})})
    lines = [f'GH{i} = "gh' + 'p_' + synthetic(36) + '"' for i in range(10)]
    item = make_item(tmp_path, "many.py", "\n".join(lines))
    assert len(scan_secrets([item], capped, ScanLimits())) == 3


def test_finding_ids_are_stable_and_not_derived_from_secret(
    tmp_path: Path, rules: RulesConfig
) -> None:
    item = make_item(tmp_path, "a.py", SOURCE_LINES["github-token"] + "\n")
    first = scan_secrets([item], rules, ScanLimits())
    second = scan_secrets([item], rules, ScanLimits())
    assert [f.id for f in first] == [f.id for f in second]
    other = SOURCE_LINES["github-token"].replace(TOKENS["github-token"], "gh" + "p_" + synthetic(36))
    item_other = make_item(tmp_path, "a.py", other + "\n")
    assert [f.id for f in scan_secrets([item_other], rules, ScanLimits())] == [f.id for f in first]


# --------------------------------------------------------------------------- #
# Fixtures end-to-end (collector -> deterministic scanners)
# --------------------------------------------------------------------------- #
VULNERABLE_RAW_SECRETS = [
    "u8jzPde0IgxLd6GncfBAepfJBd0Kh8oOOL8dKLzd",  # app/views.py
    "IBXuDL7DxtpYlS",  # config.yaml
    "Vq3-hT8w-Lz6p",  # deploy/prod.env
    "ocJ2isAjIhKtJ0RlgLKOmxgJTeKdNnFR",  # deploy/prod.env
]


def test_vulnerable_app_findings(vulnerable_app: Path, rules: RulesConfig) -> None:
    limits = ScanLimits()
    files = collect_files(vulnerable_app, limits).files
    findings = run_deterministic(files, rules, limits)
    got = {(f.file_path, f.line_start, f.rule_id) for f in findings}

    assert got == {
        ("app/views.py", 4, "generic-secret-assignment"),
        ("config.yaml", 2, "debug-enabled"),
        ("config.yaml", 4, "wildcard-bind"),
        ("config.yaml", 7, "allowed-hosts-wildcard"),
        ("config.yaml", 9, "cors-wildcard"),
        ("config.yaml", 11, "tls-verify-disabled"),
        ("config.yaml", 12, "insecure-cookie"),
        ("config.yaml", 15, "password-assignment"),
        ("config/client.json", 4, "tls-verify-disabled"),
        ("config/client.json", 7, "cors-wildcard"),
        ("deploy/prod.env", 2, "debug-enabled"),
        ("deploy/prod.env", 3, "wildcard-bind"),
        ("deploy/prod.env", 4, "password-env-assignment"),
        ("deploy/prod.env", 5, "generic-secret-unquoted"),
    }
    assert_no_leak(findings, VULNERABLE_RAW_SECRETS)
    for f in findings:
        assert f.line_end == f.line_start
        assert f.snippet and f.recommendation
        if f.category is FindingCategory.CONFIG:
            assert f.masked_secret is None
            assert f.description


def test_clean_app_has_no_findings(clean_app: Path, rules: RulesConfig) -> None:
    limits = ScanLimits()
    files = collect_files(clean_app, limits).files
    assert run_deterministic(files, rules, limits) == []


def test_config_scanner_ignores_source_files(tmp_path: Path, rules: RulesConfig) -> None:
    item = make_item(tmp_path, "settings.py", "DEBUG = True\n", "python")
    assert scan_configs([item], rules, ScanLimits()) == []


# --------------------------------------------------------------------------- #
# Config entry parser
# --------------------------------------------------------------------------- #
def _entries(text: str) -> set[tuple[int, str, str]]:
    lines = list(enumerate(text.splitlines(), start=1))
    return {(e.line, e.key, e.value) for e in iter_config_entries(lines, 1000)}


def test_parser_ini_and_toml_sections() -> None:
    text = "[server]\nhost = 0.0.0.0  ; public\n[tls.client]\nverify = false\n"
    assert _entries(text) == {(2, "server.host", "0.0.0.0"), (4, "tls.client.verify", "false")}


def test_parser_yaml_nesting_and_lists() -> None:
    text = "cors:\n  origins:\n    - '*'\n  max_age: 60\ndebug: on # comment\n"
    assert _entries(text) == {
        (3, "cors.origins", "*"),
        (4, "cors.max_age", "60"),
        (5, "debug", "on"),
    }


def test_parser_json_multiline_array() -> None:
    text = '{\n  "cors": {\n    "allowedOrigins": [\n      "*",\n      "https://a.io"\n    ]\n  }\n}\n'
    entries = _entries(text)
    assert (4, "cors.allowedOrigins", "*") in entries
    assert (5, "cors.allowedOrigins", "https://a.io") in entries


def test_parser_dotenv_export_and_urls() -> None:
    text = "export DEBUG=1\nURL=http://0.0.0.0:80\n"
    assert _entries(text) == {(1, "DEBUG", "1"), (2, "URL", "http://0.0.0.0:80")}
