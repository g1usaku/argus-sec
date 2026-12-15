"""Optional SHANNON adapter: inert by default, explicit and local-only when configured."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from argus.integrations.shannon import ACK_PHRASE, ShannonAdapter, ShannonError, is_loopback_url


@pytest.mark.parametrize(
    ("url", "ok"),
    [("http://localhost:3000", True), ("https://127.0.0.1", True), ("http://[::1]:8080/x", True),
     ("http://127.10.0.1", True), ("http://example.com", False), ("http://192.168.0.2", False),
     ("ftp://localhost", False), ("http://u:p@localhost", False), ("localhost:3000", False),
     ("http://localhost.evil.com", False), ("http://0.0.0.0", False)],
)
def test_loopback_urls(url: str, ok: bool) -> None:
    assert is_loopback_url(url) is ok


def test_from_env_is_inert_without_config(monkeypatch, tmp_path: Path) -> None:
    for name in ("ARGUS_SHANNON_CMD", "ARGUS_SHANNON_ENABLE"):
        monkeypatch.delenv(name, raising=False)
    status = ShannonAdapter.from_env(tmp_path).status()
    assert status["configured"] is False and status["run_enabled"] is False
    assert "ARGUS_SHANNON_CMD" in status["reasons"][0]
    assert not (tmp_path / "shannon").exists()  # status never creates anything


@pytest.mark.parametrize("cmd", ["shannon", "npx @keygraph/shannon", "./shannon"])
def test_relative_or_npx_commands_are_refused(monkeypatch, tmp_path: Path, cmd: str) -> None:
    monkeypatch.setenv("ARGUS_SHANNON_CMD", cmd)
    monkeypatch.setenv("ARGUS_SHANNON_ENABLE", "1")
    adapter = ShannonAdapter.from_env(tmp_path)
    assert adapter.status()["configured"] is False
    with pytest.raises(ShannonError) as err:
        adapter.start(url="http://localhost", repo=tmp_path, confirm=True, ack=ACK_PHRASE)
    assert err.value.status_code == 503


def test_disabled_and_missing_docker(tmp_path: Path) -> None:
    exe = tmp_path / "shannon"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    adapter = ShannonAdapter(state_dir=tmp_path, command=str(exe), enabled=False, which=lambda _: None)
    status = adapter.status()
    assert status["configured"] and not status["available"] and len(status["reasons"]) == 2
    with pytest.raises(ShannonError) as err:
        adapter.start(url="http://localhost", repo=tmp_path, confirm=True, ack=ACK_PHRASE)
    assert err.value.status_code == 403


def test_timeout_kills_the_run(tmp_path: Path) -> None:
    exe = tmp_path / "shannon"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)

    class Proc:
        code = None

        def poll(self):
            return self.code

        def kill(self):
            self.code = -9

        def wait(self):
            return self.code

    adapter = ShannonAdapter(state_dir=tmp_path / "state", command=str(exe), enabled=True,
                             launcher=lambda argv, cwd, log: Proc(), which=lambda _: "/bin/docker")
    job = adapter.start(url="http://127.0.0.1:1", repo=tmp_path, confirm=True, ack=ACK_PHRASE)
    adapter._jobs[job["id"]].started = time.time() - adapter.timeout_s - 1
    assert adapter.job(job["id"])["state"] == "timeout"
