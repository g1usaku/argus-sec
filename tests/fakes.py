"""Offline stand-ins for the LLM, shared by the agent, pipeline and API tests."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable

from argus.agents.client import LLMClient, LLMRequest

LINE_RE = re.compile(r"^\s*(\d+) \| (.*)$")


class FakeProvider:
    """Records requests, tracks concurrency, answers via ``handler``."""

    def __init__(self, handler: Callable[[LLMRequest], str], delay: float = 0.0) -> None:
        self.handler = handler
        self.delay = delay
        self.requests: list[LLMRequest] = []
        self.in_flight = 0
        self.max_in_flight = 0

    async def complete(self, request: LLMRequest) -> str:
        self.requests.append(request)
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            if self.delay:
                await asyncio.sleep(self.delay)
            return self.handler(request)
        finally:
            self.in_flight -= 1


def numbered_lines(prompt: str) -> dict[int, str]:
    return {int(m.group(1)): m.group(2) for line in prompt.splitlines() if (m := LINE_RE.match(line))}


def line_of(prompt: str, needle: str) -> int | None:
    return next((n for n, text in numbered_lines(prompt).items() if needle in text), None)


def oracle(request: LLMRequest) -> str:
    """Plays both agents for the fixture apps.

    Auditor: flags is_admin and the get_user query in *both* apps, so the clean
    app yields a false-positive candidate the Verifier has to reject.
    """
    prompt = request.prompt
    if request.metadata.get("agent") == "auditor":
        findings = []
        if (n := line_of(prompt, 'user.get("role")')) is not None:
            findings.append({
                "title": "Broken access control in is_admin",
                "description": "Any non-empty role string grants admin rights.",
                "severity": "medium",
                "line_start": n, "line_end": n,
                "recommendation": "Compare the role against an explicit allow-list, e.g. role == 'admin'.",
            })
        if (n := line_of(prompt, "conn.execute(")) is not None:
            findings.append({
                "title": "SQL injection in get_user",
                "description": "User input may reach the SQL query.",
                "severity": "high",
                "line_start": n, "line_end": n,
                "recommendation": "Use parameterised queries.",
            })
        return json.dumps({"findings": findings})

    # Verifier: decide on the candidate's title and the code it points at.
    title = next(line for line in prompt.splitlines() if line.startswith("- title: "))
    if "is_admin" in title:
        return json.dumps({"verdict": "confirmed", "severity": "high", "reason": "role is not checked"})
    if "WHERE id = ?" in prompt:
        return json.dumps({"verdict": "rejected", "severity": "info", "reason": "query is parameterised"})
    return json.dumps({"verdict": "confirmed", "severity": "critical", "reason": "string concatenation"})


async def _no_sleep(_: float) -> None:
    return None


def make_client(provider: FakeProvider, **kwargs) -> LLMClient:
    kwargs.setdefault("sleep", _no_sleep)
    return LLMClient(provider, **kwargs)


class FakeVaultBackend:
    """Stands in for Windows Credential Manager / Keychain / Secret Service."""

    priority = 5
    name = "FakeVault"


class FakeKeyring:
    def __init__(self, backend: object | None = None) -> None:
        self.vault: dict[tuple[str, str], str] = {}
        self.backend = backend or FakeVaultBackend()
        self.fail_on_set = False

    def get_keyring(self) -> object:
        return self.backend

    def get_password(self, service: str, account: str) -> str | None:
        return self.vault.get((service, account))

    def set_password(self, service: str, account: str, value: str) -> None:
        if self.fail_on_set:
            raise RuntimeError("locked")
        self.vault[(service, account)] = value

    def delete_password(self, service: str, account: str) -> None:
        del self.vault[(service, account)]
