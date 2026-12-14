"""Local experience memory: ``experience.db`` (SQLite) in the user's ARGUS profile.

Lives in ``ARGUS_STATE_DIR`` (default ``~/.argus``), next to ``state.json``:
per OS user, never in the scanned repository, never shared. The directory is
``0700`` and the database ``0600`` on POSIX.

What is stored is deliberately small and secret-free: a *fingerprint* (hash of
vector, rule, file type and the **masked** line), the vector/rule, verdicts and
patch outcomes. No source code, no absolute paths, no raw secrets.

Two kinds of verdicts are kept apart, so the agents never "learn" from their
own guesses:
* ``analyst_verdict`` - what the Analyst last concluded (history only);
* ``user_verdict``    - what the user confirmed or dismissed in the panel;
  this one is authoritative and overrides the Analyst on the next run.
"""

from __future__ import annotations

import contextlib
import os
import sqlite3
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

DB_NAME = "experience.db"
SCHEMA_VERSION = 1
MAX_NOTE_CHARS = 500

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cases (
    fingerprint      TEXT PRIMARY KEY,
    vector           TEXT NOT NULL,
    rule_id          TEXT,
    analyst_verdict  TEXT,
    user_verdict     TEXT,
    note             TEXT,
    seen_count       INTEGER NOT NULL DEFAULT 0,
    first_seen       TEXT NOT NULL,
    last_seen        TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS patch_outcomes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    vector      TEXT NOT NULL,
    fix_id      TEXT NOT NULL,
    outcome     TEXT NOT NULL CHECK (outcome IN ('applied', 'reverted', 'rejected')),
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS patch_by_fix ON patch_outcomes (vector, fix_id);
"""

USER_VERDICTS = frozenset({"confirmed", "false_positive"})
PATCH_OUTCOMES = frozenset({"applied", "reverted", "rejected"})


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class CaseMemory:
    fingerprint: str
    vector: str
    analyst_verdict: str | None
    user_verdict: str | None
    seen_count: int


class ExperienceStore:
    """Thread-safe; one short-lived connection per operation (laptop-friendly)."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir)
        self.path = self.state_dir / DB_NAME
        self._lock = threading.Lock()
        self._ready = False

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if not self._ready:
                self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                if not self.path.exists():
                    fd = os.open(self.path, os.O_CREAT | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
                    os.close(fd)
            conn = sqlite3.connect(self.path, timeout=5)
            try:
                if not self._ready:
                    conn.executescript(_SCHEMA)
                    conn.execute("INSERT OR IGNORE INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
                    self._ready = True
                yield conn
                conn.commit()
            finally:
                conn.close()

    # ------------------------------------------------------------------ cases
    def lookup(self, fingerprints: list[str]) -> dict[str, CaseMemory]:
        if not fingerprints:
            return {}
        out: dict[str, CaseMemory] = {}
        with self._connect() as conn:
            for i in range(0, len(fingerprints), 500):
                batch = fingerprints[i : i + 500]
                marks = ",".join("?" * len(batch))
                rows = conn.execute(
                    "SELECT fingerprint, vector, analyst_verdict, user_verdict, seen_count "
                    f"FROM cases WHERE fingerprint IN ({marks})",
                    batch,
                ).fetchall()
                for row in rows:
                    out[row[0]] = CaseMemory(*row)
        return out

    def record_analysis(self, items: list[tuple[str, str, str | None, str]]) -> None:
        """``(fingerprint, vector, rule_id, analyst_verdict)`` for every analysed hypothesis."""
        now = _now()
        with self._connect() as conn:
            conn.executemany(
                """INSERT INTO cases (fingerprint, vector, rule_id, analyst_verdict, seen_count, first_seen, last_seen)
                   VALUES (?, ?, ?, ?, 1, ?, ?)
                   ON CONFLICT(fingerprint) DO UPDATE SET
                     analyst_verdict = excluded.analyst_verdict,
                     seen_count = cases.seen_count + 1,
                     last_seen = excluded.last_seen""",
                [(fp, vec, rule, verdict, now, now) for fp, vec, rule, verdict in items],
            )

    def record_user_verdict(self, fingerprint: str, verdict: str, *, vector: str = "unknown", note: str | None = None) -> None:
        if verdict not in USER_VERDICTS:
            raise ValueError(f"verdict must be one of {sorted(USER_VERDICTS)}")
        now = _now()
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO cases (fingerprint, vector, user_verdict, note, seen_count, first_seen, last_seen)
                   VALUES (?, ?, ?, ?, 0, ?, ?)
                   ON CONFLICT(fingerprint) DO UPDATE SET
                     user_verdict = excluded.user_verdict,
                     note = COALESCE(excluded.note, cases.note),
                     last_seen = excluded.last_seen""",
                (fingerprint, vector, verdict, (note or None) and note[:MAX_NOTE_CHARS], now, now),
            )

    # ---------------------------------------------------------------- patches
    def record_patch_outcome(self, fingerprint: str, vector: str, fix_id: str, outcome: str) -> None:
        if outcome not in PATCH_OUTCOMES:
            raise ValueError(f"outcome must be one of {sorted(PATCH_OUTCOMES)}")
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO patch_outcomes (fingerprint, vector, fix_id, outcome, created_at) VALUES (?, ?, ?, ?, ?)",
                (fingerprint, vector, fix_id, outcome, _now()),
            )

    def fix_track_record(self) -> dict[tuple[str, str], dict[str, int]]:
        """``(vector, fix_id) -> {"applied": n, "reverted": n, "rejected": n}``."""
        out: dict[tuple[str, str], dict[str, int]] = {}
        with self._connect() as conn:
            for vector, fix_id, outcome, n in conn.execute(
                "SELECT vector, fix_id, outcome, COUNT(*) FROM patch_outcomes GROUP BY vector, fix_id, outcome"
            ):
                out.setdefault((vector, fix_id), {k: 0 for k in PATCH_OUTCOMES})[outcome] = n
        return out

    # ------------------------------------------------------------------ admin
    def stats(self) -> dict[str, int]:
        with self._connect() as conn:
            def one(sql: str) -> int:
                return int(conn.execute(sql).fetchone()[0])

            return {
                "cases": one("SELECT COUNT(*) FROM cases"),
                "user_confirmed": one("SELECT COUNT(*) FROM cases WHERE user_verdict = 'confirmed'"),
                "user_false_positive": one("SELECT COUNT(*) FROM cases WHERE user_verdict = 'false_positive'"),
                "patches_applied": one("SELECT COUNT(*) FROM patch_outcomes WHERE outcome = 'applied'"),
                "patches_reverted": one("SELECT COUNT(*) FROM patch_outcomes WHERE outcome = 'reverted'"),
            }

    def clear(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM cases")
            conn.execute("DELETE FROM patch_outcomes")
