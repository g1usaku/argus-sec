"""Patch Preview & Apply.

A run of the agents only *registers* patches here (in memory, per server
process); nothing touches the scanned folder until :meth:`PatchService.apply`
is called for one patch, with explicit confirmation. Before writing, every
check is repeated from scratch:

1. the run's folder is still inside an allowed root (roots are re-read: a
   folder revoked a second ago is refused);
2. the file path is relative, has no ``..``, and resolves to itself: if any
   component is a symlink (``resolve`` differs from the lexical path) the
   write is refused, so ``allowed/link -> /etc`` cannot be used;
3. the target is a regular file of bounded size, opened with ``O_NOFOLLOW``;
4. the file's SHA-256 still equals the previewed original; if it changed,
   the edits are re-applied only where the original lines are still intact
   (otherwise 409, run the agents again);
5. a backup goes to ``<ARGUS_STATE_DIR>/patch_backups/`` (``0600``), then the
   new content is written to a temporary file in the same folder and moved
   over the original with ``os.replace`` (atomic; permissions kept).

``revert`` restores the backup if the file still has the patched content.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import stat
import tempfile
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from argus.patches.diffing import masked_unified_diff
from argus.patches.edits import Edit, RebaseConflict, apply_edits, rebase_edits
from argus.redblue.blue import PatchDraft
from argus.redblue.schemas import PatchProposal

MAX_PATCHES = 500
PATCH_TTL_S = 2 * 60 * 60
MAX_PATCH_FILE_BYTES = 2 * 1024 * 1024
BACKUP_DIR = "patch_backups"


class PatchError(Exception):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


@dataclass
class PatchRecord:
    draft: PatchDraft
    root: Path  # the resolved folder the agents ran on
    created: float = field(default_factory=time.monotonic)
    status: str = "proposed"  # proposed | applied | reverted
    backup: Path | None = None
    applied_sha256: str | None = None

    @property
    def proposal(self) -> PatchProposal:
        return self.draft.proposal


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_within(target: Path, roots: Sequence[Path]) -> bool:
    return any(target == r or target.is_relative_to(r) for r in roots)


def check_relative(rel: str) -> PurePosixPath:
    path = PurePosixPath(rel)
    if not rel or "\x00" in rel or "\\" in rel or path.is_absolute() or ".." in path.parts or rel.startswith("~"):
        raise PatchError(400, "patch path is not a safe relative path")
    return path


def resolve_patch_target(root: Path, rel: str, allowed_roots: Sequence[Path]) -> Path:
    """Resolve ``root/rel`` and prove it is a regular, non-symlinked file inside
    ``root`` and inside an allowed root. Raises :class:`PatchError`."""
    roots = [r.expanduser().resolve() for r in allowed_roots]
    try:
        real_root = root.resolve(strict=True)
    except (OSError, RuntimeError):
        raise PatchError(404, "the scanned folder no longer exists") from None
    if real_root != root or not _is_within(real_root, roots):
        raise PatchError(403, "the scanned folder is no longer inside an allowed directory")
    lexical = real_root.joinpath(*check_relative(rel).parts)
    try:
        resolved = lexical.resolve(strict=True)
    except FileNotFoundError:
        raise PatchError(404, "file to patch does not exist") from None
    except (OSError, RuntimeError):
        raise PatchError(400, "file to patch cannot be resolved") from None
    if resolved != lexical:
        raise PatchError(403, "refusing to patch through a symbolic link")
    if not _is_within(resolved, [real_root]) or not _is_within(resolved, roots):
        raise PatchError(403, "file is outside the allowed directories")
    st = resolved.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise PatchError(400, "only regular files can be patched")
    if st.st_size > MAX_PATCH_FILE_BYTES:
        raise PatchError(400, "file is too large to patch")
    return resolved


def _read_nofollow(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        data = handle.read(MAX_PATCH_FILE_BYTES + 1)
    if len(data) > MAX_PATCH_FILE_BYTES:
        raise PatchError(400, "file is too large to patch")
    return data


def _atomic_write(path: Path, data: bytes) -> None:
    mode = stat.S_IMODE(path.lstat().st_mode)
    fd, tmp = tempfile.mkstemp(prefix=".argus-patch-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


class PatchService:
    """In-memory registry of proposed patches plus the apply/revert operations."""

    def __init__(
        self,
        state_dir: Path,
        *,
        mask: Callable[[str], str] = lambda s: s,
        on_outcome: Callable[[PatchRecord, str], None] | None = None,
        max_patches: int = MAX_PATCHES,
        ttl_s: float = PATCH_TTL_S,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.mask = mask
        self.on_outcome = on_outcome
        self.max_patches = max_patches
        self.ttl_s = ttl_s
        self._records: OrderedDict[str, PatchRecord] = OrderedDict()
        self._lock = threading.Lock()

    # ------------------------------------------------------------- registry
    def register(self, root: Path, drafts: Sequence[PatchDraft]) -> None:
        with self._lock:
            self._expire()
            for draft in drafts:
                self._records[draft.proposal.id] = PatchRecord(draft=draft, root=root)
                self._records.move_to_end(draft.proposal.id)
            while len(self._records) > self.max_patches:
                self._records.popitem(last=False)

    def _expire(self) -> None:
        now = time.monotonic()
        for pid in [k for k, r in self._records.items() if r.status == "proposed" and now - r.created > self.ttl_s]:
            del self._records[pid]

    def get(self, patch_id: str) -> PatchRecord:
        with self._lock:
            self._expire()
            record = self._records.get(patch_id)
        if record is None:
            raise PatchError(404, "unknown or expired patch; run the agents again")
        return record

    # -------------------------------------------------------------- preview
    def preview(self, patch_id: str, allowed_roots: Sequence[Path]) -> dict[str, Any]:
        """Patch details plus the file's live state. Reads, never writes."""
        record = self.get(patch_id)
        body: dict[str, Any] = {"patch": record.proposal.model_dump(mode="json"), "status": record.status}
        try:
            path = resolve_patch_target(record.root, record.proposal.file_path, allowed_roots)
            current = _sha(_read_nofollow(path))
        except PatchError as exc:
            body.update(state="unavailable", detail=exc.detail)
            return body
        if current == record.proposal.original_sha256:
            body["state"] = "ready"
        elif current == (record.applied_sha256 or record.proposal.patched_sha256):
            body["state"] = "applied"
        else:
            body["state"] = "changed"
        return body

    # ---------------------------------------------------------------- apply
    def apply(self, patch_id: str, allowed_roots: Sequence[Path], *, confirm: bool) -> dict[str, Any]:
        if confirm is not True:
            raise PatchError(400, "applying a patch needs explicit confirmation (confirm: true)")
        record = self.get(patch_id)
        with self._lock:  # one write at a time
            p = record.proposal
            path = resolve_patch_target(record.root, p.file_path, allowed_roots)
            try:
                raw = _read_nofollow(path)
            except OSError:
                raise PatchError(400, "file to patch cannot be read") from None
            current_sha = _sha(raw)
            if record.status == "applied" and current_sha == record.applied_sha256:
                raise PatchError(409, "patch is already applied")
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                raise PatchError(400, "file is not valid UTF-8 text") from None
            rebased = False
            if current_sha == p.original_sha256:
                new_text = record.draft.patched_text
            else:
                try:
                    edits: list[Edit] = rebase_edits(text, record.draft.edits, record.draft.originals)
                except RebaseConflict:
                    raise PatchError(409, "file changed since the preview; run the agents again") from None
                new_text = apply_edits(text, edits)
                rebased = True
                if new_text == text:
                    raise PatchError(409, "the change is already present in the file")
            new_data = new_text.encode("utf-8")

            backup = self.state_dir / BACKUP_DIR / p.id / (path.name + ".orig")
            _write_private(backup, raw)
            # Re-check right before the swap: the file must not have changed meanwhile.
            if _sha(_read_nofollow(resolve_patch_target(record.root, p.file_path, allowed_roots))) != current_sha:
                raise PatchError(409, "file changed while applying; nothing was written")
            _atomic_write(path, new_data)
            record.status = "applied"
            record.backup = backup
            record.applied_sha256 = _sha(new_data)
        if self.on_outcome:
            self.on_outcome(record, "applied")
        result = {"patch_id": p.id, "status": "applied", "file_path": p.file_path, "rebased": rebased}
        if rebased:
            result["diff"] = masked_unified_diff(text, new_text, p.file_path, self.mask)
        return result

    # --------------------------------------------------------------- revert
    def revert(self, patch_id: str, allowed_roots: Sequence[Path], *, confirm: bool) -> dict[str, Any]:
        if confirm is not True:
            raise PatchError(400, "reverting a patch needs explicit confirmation (confirm: true)")
        record = self.get(patch_id)
        with self._lock:
            if record.status != "applied" or record.backup is None:
                raise PatchError(409, "patch is not applied")
            path = resolve_patch_target(record.root, record.proposal.file_path, allowed_roots)
            if _sha(_read_nofollow(path)) != record.applied_sha256:
                raise PatchError(409, "file changed after the patch was applied; restore it manually")
            original = record.backup.read_bytes()
            _atomic_write(path, original)
            record.status = "reverted"
        if self.on_outcome:
            self.on_outcome(record, "reverted")
        return {"patch_id": record.proposal.id, "status": "reverted", "file_path": record.proposal.file_path}
