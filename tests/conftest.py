"""Shared pytest fixtures.

The oversized file is generated at test time instead of being committed:
a >512 KB blob in git would bloat every clone of the repository and add
nothing that a few lines of code cannot reproduce exactly.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from argus.models import ScanLimits

FIXTURES_DIR = Path(__file__).parent / "fixtures"
OVERSIZED_RELATIVE_PATH = "logs/huge.log"  # keep in sync with test_collector.py


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--panel-screenshot",
        default=None,
        help="save a screenshot of the web panel from the browser test to this path",
    )


@pytest.fixture
def limits() -> ScanLimits:
    return ScanLimits()


@pytest.fixture
def clean_app() -> Path:
    return FIXTURES_DIR / "clean_app"


@pytest.fixture
def vulnerable_app(tmp_path: Path, limits: ScanLimits) -> Path:
    """Copy of fixtures/vulnerable_app plus a generated file above max_file_bytes."""
    target = tmp_path / "vulnerable_app"
    shutil.copytree(FIXTURES_DIR / "vulnerable_app", target, symlinks=True)
    oversized = target / OVERSIZED_RELATIVE_PATH
    oversized.parent.mkdir(parents=True, exist_ok=True)
    oversized.write_text("A" * (limits.max_file_bytes + 1), encoding="utf-8")
    return target


# Synthetic secrets committed in fixtures/vulnerable_app (must never reach a report).
VULNERABLE_RAW_SECRETS = (
    "u8jzPde0IgxLd6GncfBAepfJBd0Kh8oOOL8dKLzd",  # app/views.py
    "IBXuDL7DxtpYlS",  # config.yaml
    "Vq3-hT8w-Lz6p",  # deploy/prod.env
    "ocJ2isAjIhKtJ0RlgLKOmxgJTeKdNnFR",  # deploy/prod.env
)


@pytest.fixture
def vulnerable_raw_secrets() -> tuple[str, ...]:
    return VULNERABLE_RAW_SECRETS


@pytest.fixture(autouse=True)
def isolated_user_state(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Every test gets its own empty ARGUS_STATE_DIR: never the real ~/.argus."""
    state_dir = tmp_path_factory.mktemp("argus_state")
    monkeypatch.setenv("ARGUS_STATE_DIR", str(state_dir))
    return state_dir


@pytest.fixture(autouse=True)
def no_real_keyring(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests never read or write the developer's real OS keyring."""
    try:
        from argus.api import secret_store
    except ImportError:  # fastapi missing: API tests are skipped anyway
        return
    monkeypatch.setattr(secret_store, "_load_keyring", lambda: None)
