"""Allowed scan roots: server-configured plus per-user, stored outside the repository.

Two sources are merged on every call (nothing is cached, so a folder allowed
from the web panel is usable by the very next request):

* **server roots** - ``ARGUS_API_ALLOWED_ROOTS`` (or the working directory),
  fixed for the lifetime of the process and never written anywhere;
* **user roots** - folders the user allowed in the web panel, kept in
  ``~/.argus/state.json`` of the OS user running ``argus-api``
  (``C:\\Users\\<name>\\.argus\\state.json`` on Windows). ``ARGUS_STATE_DIR``
  overrides the directory (tests use it so they never touch a real profile).

The state file therefore lives in each person's home directory: it is created
empty on first start, is never part of the Git checkout and is never shared
between users. Writes are atomic (temporary file + ``os.replace``), the
directory is created ``0700`` and the file ``0600`` on POSIX. A saved root
that no longer exists on this machine is reported as unavailable and simply
not used; a corrupt state file is set aside and replaced by an empty one, the
server keeps running either way.
"""

from __future__ import annotations

import json
import logging
import os
import re
import string
import sys
import tempfile
import threading
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from argus.api.paths import ApiError, is_within, resolve_existing_dir

logger = logging.getLogger("argus.api.roots")

STATE_DIR_ENV = "ARGUS_STATE_DIR"
STATE_FILE_NAME = "state.json"
STATE_VERSION = 1
MAX_USER_ROOTS = 64
MAX_STATE_BYTES = 1024 * 1024

SOURCE_SERVER = "server"
SOURCE_USER = "user"

# Panel preferences that may be stored. Anything else is rejected by the API.
DEFAULT_UI_SETTINGS: dict[str, Any] = {"last_browse_path": None, "show_hidden": False}
# LLM switch from the panel: enabled None = follow ARGUS_API_ENABLE_LLM.
# Only metadata about the API key lives here; the key itself is in the OS
# keyring / DPAPI (see argus.api.secret_store), never in this JSON file.
DEFAULT_LLM_SETTINGS: dict[str, Any] = {
    "enabled": None,
    "has_secret": False,
    "secret_backend": None,
    "key_hint": None,
    "legacy_key_dropped": False,
    "updated_at": None,
}
SECRET_BACKENDS = frozenset({"keyring", "dpapi"})
KEY_HINT_PATTERN = re.compile(r"^…[\x21-\x7e]{4}$")
MAX_API_KEY_CHARS = 512
API_KEY_PATTERN = re.compile(r"^[\x21-\x7e]{20,%d}$" % MAX_API_KEY_CHARS)


def default_state_dir() -> Path:
    override = os.environ.get(STATE_DIR_ENV, "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".argus"


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _resolve_quietly(path: Path) -> Path | None:
    """Resolved directory, or ``None`` if it is missing/unreadable on this machine."""
    try:
        resolved = path.expanduser().resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    try:
        return resolved if resolved.is_dir() else None
    except OSError:
        return None


def _same_path(a: str, b: str) -> bool:
    return os.path.normcase(os.path.normpath(a)) == os.path.normcase(os.path.normpath(b))


@dataclass(frozen=True)
class RootEntry:
    path: str
    source: str
    available: bool
    added_at: str | None = None

    def to_json(self) -> dict[str, Any]:
        name = Path(self.path).name or self.path
        return {
            "path": self.path,
            "name": name,
            "source": self.source,
            "available": self.available,
            "removable": self.source == SOURCE_USER,
            "added_at": self.added_at,
        }


class RootsManager:
    """Thread-safe owner of the user's ``state.json`` and the merged root list."""

    def __init__(self, server_roots: Sequence[Path] = (), state_dir: Path | None = None) -> None:
        self._server_roots = [Path(p) for p in server_roots]
        self.state_dir = Path(state_dir) if state_dir is not None else default_state_dir()
        self.state_file = self.state_dir / STATE_FILE_NAME
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ state
    def ensure_initialized(self) -> bool:
        """Create an empty per-user state on first start. Never raises."""
        with self._lock:
            if self.state_file.exists():
                return True
            try:
                self._write(self._empty_state())
                return True
            except OSError as exc:
                logger.warning("cannot create %s: %s", self.state_file, type(exc).__name__)
                return False

    @staticmethod
    def _empty_state() -> dict[str, Any]:
        return {
            "version": STATE_VERSION,
            "allowed_roots": [],
            "ui": dict(DEFAULT_UI_SETTINGS),
            "llm": dict(DEFAULT_LLM_SETTINGS),
        }

    def _read(self) -> dict[str, Any]:
        """Current state from disk (re-read every time: no stale cache)."""
        try:
            if self.state_file.stat().st_size > MAX_STATE_BYTES:
                raise ValueError("state file too large")
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return self._empty_state()
        except (OSError, ValueError) as exc:
            logger.warning("ignoring unreadable %s (%s)", self.state_file, type(exc).__name__)
            self._set_aside_corrupt()
            return self._empty_state()
        return self._normalize(data)

    def _set_aside_corrupt(self) -> None:
        try:
            os.replace(self.state_file, self.state_file.with_name(STATE_FILE_NAME + ".corrupt"))
        except OSError:
            pass

    @staticmethod
    def _normalize(data: Any) -> dict[str, Any]:
        state = RootsManager._empty_state()
        if not isinstance(data, dict):
            return state
        roots: list[dict[str, Any]] = []
        raw_roots = data.get("allowed_roots")
        for item in raw_roots if isinstance(raw_roots, list) else []:
            if isinstance(item, str):
                item = {"path": item}
            if not isinstance(item, dict) or not isinstance(item.get("path"), str) or not item["path"].strip():
                continue
            if "\x00" in item["path"]:
                continue
            added = item.get("added_at") if isinstance(item.get("added_at"), str) else None
            if not any(_same_path(r["path"], item["path"]) for r in roots):
                roots.append({"path": item["path"], "added_at": added})
        state["allowed_roots"] = roots[:MAX_USER_ROOTS]
        ui = data.get("ui") if isinstance(data.get("ui"), dict) else {}
        state["ui"] = _clean_ui_settings(ui)
        llm = data.get("llm") if isinstance(data.get("llm"), dict) else {}
        state["llm"] = clean_llm_settings(llm)
        legacy = llm.get("api_key")  # plaintext key written by older versions
        if isinstance(legacy, str) and API_KEY_PATTERN.match(legacy.strip()):
            state["_legacy_api_key"] = legacy.strip()
        elif legacy is not None:
            state["_legacy_api_key"] = ""  # junk: drop it on the next write
        return state

    def _write(self, state: dict[str, Any]) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp_name = tempfile.mkstemp(prefix=".state-", suffix=".tmp", dir=self.state_dir)
        try:
            # "_"-prefixed keys are in-memory only (e.g. a legacy plaintext key
            # being migrated): they are never written back.
            public = {k: v for k, v in state.items() if not k.startswith("_")}
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(public, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            if os.name != "nt":
                os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, self.state_file)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def _save(self, state: dict[str, Any]) -> None:
        try:
            self._write(state)
        except OSError:
            logger.error("cannot write %s", self.state_file)
            raise ApiError(500, "cannot save settings to the user state file") from None

    # ------------------------------------------------------------------ roots
    def list_roots(self) -> list[RootEntry]:
        """Server roots first, then the user's, each marked available or not."""
        entries: list[RootEntry] = []
        seen: list[Path] = []
        for root in self._server_roots:
            resolved = _resolve_quietly(root)
            shown = str(resolved or root.expanduser().absolute())
            if resolved is not None and resolved in seen:
                continue
            if resolved is not None:
                seen.append(resolved)
            entries.append(RootEntry(shown, SOURCE_SERVER, resolved is not None))
        for item in self._read()["allowed_roots"]:
            resolved = _resolve_quietly(Path(item["path"]))
            if resolved is not None and resolved in seen:
                continue
            if resolved is not None:
                seen.append(resolved)
            entries.append(RootEntry(item["path"], SOURCE_USER, resolved is not None, item.get("added_at")))
        return entries

    def effective_roots(self) -> list[Path]:
        """Resolved, existing directories that may be browsed and scanned right now."""
        roots: list[Path] = []
        for entry in self.list_roots():
            if entry.available:
                resolved = _resolve_quietly(Path(entry.path))
                if resolved is not None and resolved not in roots:
                    roots.append(resolved)
        return roots

    def has_user_roots(self) -> bool:
        return any(e.source == SOURCE_USER and e.available for e in self.list_roots())

    def add_root(self, raw: str) -> RootEntry:
        """Allow a directory for this OS user. Idempotent."""
        if not Path(raw.strip()).expanduser().is_absolute():
            raise ApiError(400, "path must be absolute")
        resolved = resolve_existing_dir(raw)
        with self._lock:
            state = self._read()
            for item in state["allowed_roots"]:
                if _resolve_quietly(Path(item["path"])) == resolved:
                    return RootEntry(item["path"], SOURCE_USER, True, item.get("added_at"))
            if len(state["allowed_roots"]) >= MAX_USER_ROOTS:
                raise ApiError(400, f"too many allowed folders (max {MAX_USER_ROOTS})")
            entry = {"path": str(resolved), "added_at": _now()}
            state["allowed_roots"].append(entry)
            self._save(state)
        logger.info("user allowed a new root folder")
        return RootEntry(entry["path"], SOURCE_USER, True, entry["added_at"])

    def remove_root(self, raw: str) -> None:
        value = raw.strip()
        resolved = _resolve_quietly(Path(value)) if value else None
        with self._lock:
            state = self._read()
            kept = [
                item for item in state["allowed_roots"]
                if not (_same_path(item["path"], value)
                        or (resolved is not None and _resolve_quietly(Path(item["path"])) == resolved))
            ]
            if len(kept) == len(state["allowed_roots"]):
                if any(_same_path(str(r.expanduser().absolute()), value)
                       or (resolved is not None and _resolve_quietly(r) == resolved)
                       for r in self._server_roots):
                    raise ApiError(409, "this folder is configured on the server (ARGUS_API_ALLOWED_ROOTS)")
                raise ApiError(404, "folder is not in the user's allowed list")
            state["allowed_roots"] = kept
            self._save(state)

    # ------------------------------------------------------------- settings
    def ui_settings(self) -> dict[str, Any]:
        return dict(self._read()["ui"])

    def update_ui_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            state = self._read()
            state["ui"] = _clean_ui_settings({**state["ui"], **updates})
            self._save(state)
            return dict(state["ui"])

    # ------------------------------------------------------------------ llm
    def llm_settings(self) -> dict[str, Any]:
        """LLM switch and key metadata (never the key itself)."""
        return dict(self._read()["llm"])

    def legacy_api_key(self) -> str | None:
        """A plaintext key left by an older version (``""`` = unusable leftover), or ``None``."""
        return self._read().get("_legacy_api_key")

    def update_llm_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            state = self._read()
            state["llm"] = clean_llm_settings({**state["llm"], **updates, "updated_at": _now()})
            self._save(state)
            return dict(state["llm"])

    # ----------------------------------------------------------- suggestions
    def suggestions(self) -> list[dict[str, Any]]:
        roots = self.effective_roots()
        result = []
        for kind, label, path in system_entry_points():
            resolved = _resolve_quietly(path)
            if resolved is None:
                continue
            result.append({
                "kind": kind,
                "label": label,
                "path": str(resolved),
                "granted": is_within(resolved, roots),
            })
        return result


def _clean_ui_settings(raw: dict[str, Any]) -> dict[str, Any]:
    clean = dict(DEFAULT_UI_SETTINGS)
    last = raw.get("last_browse_path")
    if isinstance(last, str) and last.strip() and "\x00" not in last and len(last) <= 4096:
        clean["last_browse_path"] = last
    clean["show_hidden"] = raw.get("show_hidden") is True
    return clean


def clean_llm_settings(raw: dict[str, Any]) -> dict[str, Any]:
    clean = dict(DEFAULT_LLM_SETTINGS)
    if isinstance(raw.get("enabled"), bool):
        clean["enabled"] = raw["enabled"]
    backend = raw.get("secret_backend")
    hint = raw.get("key_hint")
    if raw.get("has_secret") is True and backend in SECRET_BACKENDS:
        clean["has_secret"] = True
        clean["secret_backend"] = backend
        clean["key_hint"] = hint if isinstance(hint, str) and KEY_HINT_PATTERN.match(hint) else None
    clean["legacy_key_dropped"] = raw.get("legacy_key_dropped") is True
    if isinstance(raw.get("updated_at"), str):
        clean["updated_at"] = raw["updated_at"]
    return clean


# --------------------------------------------------------------------------- #
# Entry points on this machine (home, Desktop, Downloads, Documents, drives)
# --------------------------------------------------------------------------- #
_XDG_KEYS = {"desktop": "XDG_DESKTOP_DIR", "downloads": "XDG_DOWNLOAD_DIR", "documents": "XDG_DOCUMENTS_DIR"}
_FOLDER_NAMES = {"desktop": "Desktop", "downloads": "Downloads", "documents": "Documents"}
_LABELS = {"home": "Домашняя папка", "desktop": "Рабочий стол", "downloads": "Загрузки", "documents": "Документы"}


def _xdg_dirs(home: Path) -> dict[str, Path]:
    """Localized folder names on Linux (e.g. ``~/Рабочий стол``) from user-dirs.dirs."""
    config = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config") / "user-dirs.dirs"
    found: dict[str, Path] = {}
    try:
        lines = config.read_text(encoding="utf-8").splitlines()
    except OSError:
        return found
    for line in lines:
        key, _, value = line.partition("=")
        value = value.strip().strip('"')
        if not value:
            continue
        value = value.replace("$HOME", str(home))
        for kind, xdg in _XDG_KEYS.items():
            if key.strip() == xdg and Path(value) != home:
                found[kind] = Path(value)
    return found


def _known_folder(kind: str, home: Path, xdg: dict[str, Path]) -> Path:
    if kind in xdg:
        return xdg[kind]
    plain = home / _FOLDER_NAMES[kind]
    onedrive = os.environ.get("OneDrive")
    if os.name == "nt" and kind in ("desktop", "documents") and onedrive and not plain.is_dir():
        return Path(onedrive) / _FOLDER_NAMES[kind]  # folder redirected to OneDrive
    return plain


def _drives() -> Iterable[Path]:
    if os.name == "nt":
        list_drives = getattr(os, "listdrives", None)
        if list_drives is not None:  # Python 3.12+
            try:
                return [Path(d) for d in list_drives()]
            except OSError:
                pass
        return [Path(f"{letter}:\\") for letter in string.ascii_uppercase if Path(f"{letter}:\\").exists()]
    drives = [Path("/")]
    user = os.environ.get("USER") or os.environ.get("USERNAME") or ""
    mount_parents = [Path("/Volumes")] if sys.platform == "darwin" else (
        [Path("/media") / user, Path("/run/media") / user, Path("/mnt")] if user else [Path("/mnt")]
    )
    for parent in mount_parents:
        try:
            drives.extend(sorted(p for p in parent.iterdir() if p.is_dir()))
        except OSError:
            continue
    return drives


def system_entry_points() -> list[tuple[str, str, Path]]:
    """(kind, label, path) for the standard places a user keeps projects."""
    home = Path.home()
    xdg = _xdg_dirs(home) if sys.platform.startswith("linux") else {}
    points: list[tuple[str, str, Path]] = [("home", _LABELS["home"], home)]
    for kind in ("desktop", "downloads", "documents"):
        points.append((kind, _LABELS[kind], _known_folder(kind, home, xdg)))
    for drive in _drives():
        text = str(drive)
        label = f"Диск {text.rstrip(chr(92))}" if os.name == "nt" else ("Корень диска /" if text == "/" else f"Диск {drive.name}")
        points.append(("drive", label, drive))
    return points
