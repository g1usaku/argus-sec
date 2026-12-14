"""Scan filters (default + user globs) and run limits, with warnings."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from argus.chunker import chunk_chars, chunk_files
from argus.collector import collect_files, load_limits
from argus.models import ScanLimits, SkipReason
from argus.scan_warnings import build_warnings


def write(root: Path, rel: str, text: str = "x = 1\n") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def reasons(result) -> dict[str, SkipReason]:
    return {s.relative_path: s.reason for s in result.skipped}


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    for rel in [
        "app/main.py", "app/generated/models_pb2.py", "dist/keep.py", "dist/bundle.js",
        ".venv/lib/site.py", "venv/x.py", ".pytest_cache/v/cache", ".mypy_cache/a.json",
        "pkg.egg-info/PKG-INFO", "docs/notes.md", "media/clip.mp4", "media/song.wav",
    ]:
        write(root, rel)
    return root


def test_default_filters_skip_venvs_caches_builds_and_media(tree: Path) -> None:
    result = collect_files(tree, ScanLimits())
    got = reasons(result)
    for rel in (".venv", "venv", ".pytest_cache", ".mypy_cache", "dist"):
        assert got[rel] is SkipReason.IGNORED_DIR
    assert got["pkg.egg-info"] is SkipReason.EXCLUDED_PATTERN
    assert got["media/clip.mp4"] is SkipReason.IGNORED_EXTENSION
    assert got["media/song.wav"] is SkipReason.IGNORED_EXTENSION
    assert {f.relative_path for f in result.files} == {"app/main.py", "app/generated/models_pb2.py", "docs/notes.md"}


def test_user_exclude_globs_by_path_and_name(tree: Path) -> None:
    limits = ScanLimits(exclude_globs=["app/generated/**", "*.md"])
    got = reasons(collect_files(tree, limits))
    assert got["app/generated"] is SkipReason.EXCLUDED_PATTERN  # pruned, not walked
    assert got["docs/notes.md"] is SkipReason.EXCLUDED_PATTERN


def test_include_globs_are_exceptions_to_ignored_dirs_and_extensions(tree: Path) -> None:
    limits = ScanLimits(include_globs=["dist/keep.py", "media/*.wav"])
    result = collect_files(tree, limits)
    files = {f.relative_path for f in result.files}
    assert "dist/keep.py" in files and "media/song.wav" in files
    assert "dist/bundle.js" not in files  # only the exception, not the whole folder
    assert reasons(result)["dist/bundle.js"] is SkipReason.IGNORED_DIR
    assert ".venv/lib/site.py" not in files  # a bare-name include never re-opens other dirs


def test_include_never_lifts_hard_limits(tmp_path: Path) -> None:
    root = tmp_path / "p"
    write(root, "big.py", "a" * 2000)
    limits = ScanLimits(max_file_bytes=1000, include_globs=["big.py"])
    assert reasons(collect_files(root, limits))["big.py"] is SkipReason.FILE_TOO_LARGE


def test_max_total_bytes_stops_collection(tmp_path: Path) -> None:
    root = tmp_path / "p"
    for i in range(5):
        write(root, f"f{i}.py", "a" * 400)
    result = collect_files(root, ScanLimits(max_total_bytes=1000))
    assert len(result.files) == 2
    assert result.stats()["skipped_max_total_bytes_exceeded"] == 3


@pytest.mark.parametrize("bad", ["", "   ", "../etc/*", "a/../../b", "x" * 300])
def test_bad_globs_are_rejected(bad: str) -> None:
    with pytest.raises(ValidationError):
        ScanLimits(exclude_globs=[bad])


def test_globs_are_normalised() -> None:
    limits = ScanLimits(exclude_globs=["./build/**", "/gen\\out/*"])
    assert limits.exclude_globs == frozenset({"build/**", "gen/out/*"})


def test_limits_yaml_has_new_keys() -> None:
    limits = load_limits()
    assert limits.max_total_bytes == 50 * 1024 * 1024
    assert limits.max_llm_context_chars == 400_000
    assert "*.egg-info" in limits.exclude_globs and ".pytest_cache" in limits.ignored_dirs


def test_llm_context_budget_caps_chunks(tmp_path: Path) -> None:
    root = tmp_path / "p"
    for i in range(10):
        write(root, f"m{i}.py", "\n".join(f"v{n} = {n}" for n in range(200)))
    limits = ScanLimits(max_chunk_chars=1000, max_llm_context_chars=3000)
    chunks = chunk_files(collect_files(root, limits).files, limits)
    assert chunks and chunk_chars(chunks) <= 3000


def test_warnings_explain_what_limits_cut(tmp_path: Path) -> None:
    root = tmp_path / "p"
    for i in range(4):
        write(root, f"f{i}.py")
    write(root, "big.py", "a" * 3000)
    limits = ScanLimits(max_files=2, max_file_bytes=1000)
    stats = collect_files(root, limits).stats()
    codes = {w.code: w for w in build_warnings(stats, limits)}
    assert codes["max_files_exceeded"].count == 2 and codes["max_files_exceeded"].limit == 2
    assert codes["file_too_large"].count == 1
    assert build_warnings({"llm_context_limit_reached": 1}, limits)[0].code == "llm_context_limit"
    assert build_warnings({}, limits) == []
