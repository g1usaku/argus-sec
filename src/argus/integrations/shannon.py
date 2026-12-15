"""Optional adapter for SHANNON (https://github.com/KeygraphHQ/shannon).

SHANNON is an autonomous pentester that *actively exploits* a running web
application. ARGUS never installs, downloads, clones or starts it on its own:

* nothing happens at import or server start; ``status()`` only looks at the
  configured local path and at ``PATH`` for ``docker``;
* the adapter is inert unless the user points ``ARGUS_SHANNON_CMD`` at a
  local SHANNON executable they installed themselves (no ``npx`` fallback,
  which would download code), **and** sets ``ARGUS_SHANNON_ENABLE=1``;
* a run is started manually, one at a time, with ``confirm: true`` and the
  acknowledgement phrase, only against a loopback URL (``localhost``,
  ``127.0.0.1``, ``::1``) and a repository folder inside the allowed roots;
* the process gets an argument list (no shell); its output goes to a log in
  ``<ARGUS_STATE_DIR>/shannon/``; a timeout stops it.

If SHANNON is missing or misconfigured, ``status()`` says why and everything
else in ARGUS, including Red -> Blue -> Analyst, works exactly the same.
"""

from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
import threading
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

CMD_ENV = "ARGUS_SHANNON_CMD"
ENABLE_ENV = "ARGUS_SHANNON_ENABLE"
TIMEOUT_ENV = "ARGUS_SHANNON_TIMEOUT_S"
DEFAULT_TIMEOUT_S = 4 * 60 * 60
ACK_PHRASE = "I own this local test target"
LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain"})
MAX_LOG_TAIL = 4000
UPSTREAM = "https://github.com/KeygraphHQ/shannon"


class ShannonError(Exception):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def is_loopback_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        return False
    host = parts.hostname.lower()
    if host in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


Launcher = Callable[[list[str], Path, Path], "subprocess.Popen[bytes]"]


def _default_launcher(argv: list[str], cwd: Path, log: Path) -> subprocess.Popen[bytes]:  # pragma: no cover - real process
    handle = open(log, "ab")  # noqa: SIM115 - owned by the process for its lifetime
    return subprocess.Popen(argv, cwd=cwd, stdout=handle, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, shell=False)


@dataclass
class ShannonJob:
    id: str
    url: str
    repo_name: str
    log: Path
    started: float
    process: Any
    timeout_s: float
    finished: float | None = None
    returncode: int | None = None
    timed_out: bool = False

    def to_json(self) -> dict[str, Any]:
        running = self.returncode is None
        return {
            "id": self.id,
            "url": self.url,
            "repo": self.repo_name,
            "state": "running" if running else ("timeout" if self.timed_out else ("finished" if self.returncode == 0 else "failed")),
            "returncode": self.returncode,
            "elapsed_s": int((self.finished or time.time()) - self.started),
            "log_tail": _tail(self.log),
        }


def _tail(path: Path) -> str:
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(size - MAX_LOG_TAIL, 0))
            return handle.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


@dataclass
class ShannonAdapter:
    state_dir: Path
    command: str | None = None
    enabled: bool = False
    timeout_s: float = DEFAULT_TIMEOUT_S
    launcher: Launcher = _default_launcher
    which: Callable[[str], str | None] = shutil.which
    _jobs: dict[str, ShannonJob] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @classmethod
    def from_env(cls, state_dir: Path) -> ShannonAdapter:
        try:
            timeout = float(os.environ.get(TIMEOUT_ENV, DEFAULT_TIMEOUT_S))
        except ValueError:
            timeout = DEFAULT_TIMEOUT_S
        return cls(
            state_dir=Path(state_dir),
            command=os.environ.get(CMD_ENV, "").strip() or None,
            enabled=os.environ.get(ENABLE_ENV, "0") == "1",
            timeout_s=max(60.0, min(timeout, 24 * 3600.0)),
        )

    # --------------------------------------------------------------- status
    def _executable(self) -> tuple[Path | None, str | None]:
        if not self.command:
            return None, f"not configured: set {CMD_ENV} to a local SHANNON executable"
        path = Path(self.command).expanduser()
        if not path.is_absolute():
            return None, f"{CMD_ENV} must be an absolute path (ARGUS never looks SHANNON up on PATH or via npx)"
        if not path.is_file():
            return None, "the configured SHANNON executable was not found"
        if not os.access(path, os.X_OK):
            return None, "the configured SHANNON file is not executable"
        return path, None

    def status(self) -> dict[str, Any]:
        exe, problem = self._executable()
        docker = self.which("docker") is not None
        reasons = [problem] if problem else []
        if exe and not docker:
            reasons.append("docker was not found on PATH (SHANNON runs its worker in Docker)")
        if exe and not self.enabled:
            reasons.append(f"runs are disabled: set {ENABLE_ENV}=1 to allow manual runs")
        with self._lock:
            self._poll()
            running = [j.id for j in self._jobs.values() if j.returncode is None]
        return {
            "configured": exe is not None,
            "available": exe is not None and docker,
            "run_enabled": exe is not None and docker and self.enabled,
            "docker": docker,
            "reasons": reasons,
            "running_jobs": running,
            "ack_phrase": ACK_PHRASE,
            "upstream": UPSTREAM,
            "warning": "SHANNON actively exploits the target. Run it only against local applications you own.",
        }

    # ------------------------------------------------------------------ run
    def build_argv(self, exe: Path, url: str, repo: Path) -> list[str]:
        return [str(exe), "start", "-u", url, "-r", str(repo)]

    def start(self, *, url: str, repo: Path, confirm: bool, ack: str) -> dict[str, Any]:
        """``repo`` must already be resolved and checked against the allowed roots."""
        if confirm is not True or ack.strip() != ACK_PHRASE:
            raise ShannonError(400, "a SHANNON run needs confirm: true and the acknowledgement phrase")
        exe, problem = self._executable()
        if exe is None:
            raise ShannonError(503, f"SHANNON is unavailable: {problem}")
        if not self.enabled:
            raise ShannonError(403, f"SHANNON runs are disabled ({ENABLE_ENV}=1 to allow)")
        if self.which("docker") is None:
            raise ShannonError(503, "SHANNON is unavailable: docker was not found on PATH")
        if not is_loopback_url(url):
            raise ShannonError(403, "SHANNON may only target a local application (http://localhost, 127.0.0.1 or [::1])")
        with self._lock:
            self._poll()
            if any(j.returncode is None for j in self._jobs.values()):
                raise ShannonError(429, "a SHANNON run is already in progress")
            job_id = uuid.uuid4().hex[:12]
            log_dir = self.state_dir / "shannon"
            log_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            log = log_dir / f"{job_id}.log"
            fd = os.open(log, os.O_CREAT | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
            os.close(fd)
            try:
                process = self.launcher(self.build_argv(exe, url, repo), repo, log)
            except OSError:
                raise ShannonError(503, "SHANNON could not be started") from None
            job = ShannonJob(job_id, url, repo.name, log, time.time(), process, self.timeout_s)
            self._jobs[job_id] = job
            return job.to_json()

    def _poll(self) -> None:
        now = time.time()
        for job in self._jobs.values():
            if job.returncode is not None:
                continue
            code = job.process.poll()
            if code is None and now - job.started > job.timeout_s:
                job.process.kill()
                job.timed_out = True
                code = job.process.wait()
            if code is not None:
                job.returncode = code
                job.finished = now

    def job(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            self._poll()
            job = self._jobs.get(job_id)
            if job is None:
                raise ShannonError(404, "unknown SHANNON run")
            return job.to_json()

    def stop(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise ShannonError(404, "unknown SHANNON run")
            if job.returncode is None:
                job.process.terminate()
            self._poll()
            return job.to_json()


def repo_inside(repo: Path, roots: Sequence[Path]) -> bool:
    return any(repo == r or repo.is_relative_to(r) for r in roots)
