"""File Collector & Filter.

Walks a target directory and decides, for every entry, whether it is handed to
the scanners (``FileItem``) or skipped (``SkippedFile`` with a reason).

Safety properties:
* symlinks are never followed (``os.walk(followlinks=False)`` + explicit lstat);
* only regular files are opened (FIFOs/devices could block or be huge);
* files are opened with ``O_NOFOLLOW`` where the OS supports it, which closes
  the race between the lstat check and the open;
* at most ``BINARY_SNIFF_BYTES`` are read per file during collection;
* the result is deterministic (directories and files are visited sorted).
"""

from __future__ import annotations

import fnmatch
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from pydantic import ValidationError

from argus.models import FileItem, ScanLimits, SkippedFile, SkipReason

BINARY_SNIFF_BYTES = 8192
MAX_CONFIG_BYTES = 64 * 1024
LIMITS_ENV_VAR = "ARGUS_LIMITS_PATH"
DEFAULT_LIMITS_PATH = Path(__file__).resolve().parents[2] / "config" / "limits.yaml"

LANGUAGE_BY_EXTENSION: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".rb": "ruby",
    ".php": "php",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".cs": "csharp",
    ".swift": "swift",
    ".sh": "shell",
    ".bash": "shell",
    ".sql": "sql",
    ".html": "html",
    ".css": "css",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".toml": "toml",
    ".ini": "ini",
    ".cfg": "ini",
    ".conf": "ini",
    ".env": "dotenv",
    ".xml": "xml",
    ".tf": "terraform",
    ".md": "markdown",
}

LANGUAGE_BY_FILENAME: dict[str, str] = {
    "dockerfile": "dockerfile",
    "makefile": "makefile",
    ".env": "dotenv",
}


class LimitsConfigError(ValueError):
    """Raised when limits.yaml exists but is malformed or unsafe."""


@dataclass
class CollectionResult:
    """Output of :func:`collect_files`."""

    root: Path
    files: list[FileItem] = field(default_factory=list)
    skipped: list[SkippedFile] = field(default_factory=list)

    def stats(self) -> dict[str, int]:
        result = {
            "collected_files": len(self.files),
            "skipped_files": len(self.skipped),
            "collected_bytes": sum(f.size_bytes for f in self.files),
        }
        for reason in SkipReason:
            result[f"skipped_{reason.value}"] = sum(
                1 for s in self.skipped if s.reason is reason
            )
        return result


# --------------------------------------------------------------------------- #
# Limits loading
# --------------------------------------------------------------------------- #
def load_limits(path: str | Path | None = None) -> ScanLimits:
    """Load limits from ``path``, ``$ARGUS_LIMITS_PATH`` or ``config/limits.yaml``.

    * file missing  -> safe defaults from :class:`ScanLimits`;
    * key missing   -> that key's safe default;
    * bad YAML, unknown key, out-of-range value -> :class:`LimitsConfigError`.
      We fail closed rather than run with limits the user did not intend.
    """
    if path is None:
        env_path = os.environ.get(LIMITS_ENV_VAR)
        path = Path(env_path) if env_path else DEFAULT_LIMITS_PATH
    config_path = Path(path)

    if not config_path.is_file():
        return ScanLimits()
    if config_path.stat().st_size > MAX_CONFIG_BYTES:
        raise LimitsConfigError(f"{config_path} is larger than {MAX_CONFIG_BYTES} bytes")

    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise LimitsConfigError(f"cannot parse {config_path}: {exc}") from exc

    if raw is None:
        return ScanLimits()
    if not isinstance(raw, dict):
        raise LimitsConfigError(f"{config_path} must contain a mapping at top level")

    try:
        return ScanLimits.model_validate(raw)
    except ValidationError as exc:
        raise LimitsConfigError(f"invalid limits in {config_path}: {exc}") from exc


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def has_ignored_extension(name: str, limits: ScanLimits) -> bool:
    lowered = name.lower()
    return any(lowered.endswith(suffix) for suffix in limits.ignored_extensions)


def matches_any(rel: str, name: str, patterns: frozenset[str]) -> bool:
    """True if ``rel`` (POSIX, relative to the root) or ``name`` matches a glob.

    A pattern ``dir/**`` or ``dir/*`` also matches ``dir`` itself, so it prunes
    the whole directory instead of descending into it.
    """
    for pattern in patterns:
        if fnmatch.fnmatchcase(rel, pattern) or fnmatch.fnmatchcase(name, pattern):
            return True
        for suffix in ("/**", "/*"):
            if pattern.endswith(suffix) and fnmatch.fnmatchcase(rel, pattern[: -len(suffix)]):
                return True
    return False


def _include_reaches(rel_dir: str, patterns: frozenset[str]) -> bool:
    """True if an include pattern may match ``rel_dir`` or something inside it,
    so an otherwise ignored directory must still be walked.

    Only patterns with a path (``dist/keep.py``, ``vendor/**``) open ignored
    directories; a bare-name pattern such as ``*.min.js`` matches files in the
    folders that are walked anyway and never drags ``node_modules`` back in.
    """
    name = rel_dir.rsplit("/", 1)[-1]
    parts = rel_dir.split("/")
    for pattern in patterns:
        if matches_any(rel_dir, name, frozenset({pattern})):
            return True
        segments = pattern.split("/")
        if len(segments) > len(parts) and all(
            fnmatch.fnmatchcase(part, seg) for part, seg in zip(parts, segments, strict=False)
        ):
            return True
    return False


def detect_language(name: str, extension: str) -> str | None:
    lowered = name.lower()
    if lowered in LANGUAGE_BY_FILENAME:
        return LANGUAGE_BY_FILENAME[lowered]
    if lowered.startswith(".env."):  # .env.local, .env.production, ...
        return "dotenv"
    return LANGUAGE_BY_EXTENSION.get(extension)


def is_binary_file(path: Path) -> bool:
    """True if the first 8 KB contain a NUL byte. Never follows symlinks."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        return b"\x00" in handle.read(BINARY_SNIFF_BYTES)


def _rel(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


# --------------------------------------------------------------------------- #
# Collection
# --------------------------------------------------------------------------- #
def collect_files(root: str | Path, limits: ScanLimits | None = None) -> CollectionResult:
    """Walk ``root`` and split its contents into collected and skipped files."""
    limits = limits or load_limits()
    root_path = Path(root).resolve(strict=True)
    if not root_path.is_dir():
        raise NotADirectoryError(f"scan target is not a directory: {root_path}")

    result = CollectionResult(root=root_path)
    budget = _Budget(limits.max_total_bytes)

    for dirpath, dirnames, filenames in os.walk(root_path, topdown=True, followlinks=False):
        current = Path(dirpath)
        depth = len(current.relative_to(root_path).parts)

        dirnames.sort()
        kept_dirs: list[str] = []
        for name in dirnames:
            sub = current / name
            rel = _rel(sub, root_path)
            kept_by_user = _include_reaches(rel, limits.include_globs)
            if sub.is_symlink():
                result.skipped.append(SkippedFile(relative_path=rel, reason=SkipReason.SYMLINK))
            elif name in limits.ignored_dirs and not kept_by_user:
                result.skipped.append(
                    SkippedFile(relative_path=rel, reason=SkipReason.IGNORED_DIR)
                )
            elif matches_any(rel, name, limits.exclude_globs) and not kept_by_user:
                result.skipped.append(
                    SkippedFile(relative_path=rel, reason=SkipReason.EXCLUDED_PATTERN)
                )
            elif depth + 1 > limits.max_depth:
                result.skipped.append(
                    SkippedFile(
                        relative_path=rel,
                        reason=SkipReason.MAX_DEPTH_EXCEEDED,
                        detail=f"depth {depth + 1} > {limits.max_depth}",
                    )
                )
            else:
                kept_dirs.append(name)
        dirnames[:] = kept_dirs  # prune in place so os.walk never descends

        for name in sorted(filenames):
            entry = _classify_file(current / name, root_path, limits, len(result.files), budget)
            if isinstance(entry, FileItem):
                budget.used += entry.size_bytes
                result.files.append(entry)
            else:
                result.skipped.append(entry)

    return result


@dataclass
class _Budget:
    limit: int
    used: int = 0


def _is_inside_ignored_dir(rel: str, limits: ScanLimits) -> bool:
    """True if one of the parent folders is ignored (walked only because an
    include pattern might match inside it)."""
    parts = rel.split("/")[:-1]
    for i, name in enumerate(parts):
        if name in limits.ignored_dirs or matches_any("/".join(parts[: i + 1]), name, limits.exclude_globs):
            return True
    return False


def _classify_file(
    path: Path,
    root: Path,
    limits: ScanLimits,
    collected_so_far: int,
    budget: _Budget | None = None,
) -> FileItem | SkippedFile:
    rel = _rel(path, root)
    included = bool(limits.include_globs) and matches_any(rel, path.name, limits.include_globs)

    def skip(reason: SkipReason, detail: str | None = None) -> SkippedFile:
        return SkippedFile(relative_path=rel, reason=reason, detail=detail)

    try:
        st = path.lstat()
    except OSError as exc:
        return skip(SkipReason.UNREADABLE, type(exc).__name__)

    if stat.S_ISLNK(st.st_mode):
        return skip(SkipReason.SYMLINK)
    if not stat.S_ISREG(st.st_mode):
        return skip(SkipReason.NOT_REGULAR_FILE)
    # Cheap metadata checks first; content is read only if everything passes.
    if not included and limits.include_globs and _is_inside_ignored_dir(rel, limits):
        return skip(SkipReason.IGNORED_DIR, "inside an ignored folder")
    if not included and has_ignored_extension(path.name, limits):
        return skip(SkipReason.IGNORED_EXTENSION)
    if not included and matches_any(rel, path.name, limits.exclude_globs):
        return skip(SkipReason.EXCLUDED_PATTERN)
    if st.st_size > limits.max_file_bytes:
        return skip(
            SkipReason.FILE_TOO_LARGE, f"{st.st_size} > {limits.max_file_bytes} bytes"
        )
    if collected_so_far >= limits.max_files:
        return skip(SkipReason.MAX_FILES_EXCEEDED, f"limit {limits.max_files}")
    if budget is not None and budget.used + st.st_size > budget.limit:
        return skip(SkipReason.MAX_TOTAL_BYTES_EXCEEDED, f"limit {budget.limit} bytes")

    try:
        if is_binary_file(path):
            return skip(SkipReason.BINARY_FILE)
    except OSError as exc:
        return skip(SkipReason.UNREADABLE, type(exc).__name__)

    extension = path.suffix.lower()
    return FileItem(
        path=path,
        relative_path=rel,
        size_bytes=st.st_size,
        extension=extension,
        language=detect_language(path.name, extension),
    )
