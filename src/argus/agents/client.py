"""Provider-agnostic LLM client used by every ARGUS agent.

* ``LLMProvider`` is the only thing that talks to a model. Production uses
  :class:`argus.agents.anthropic_provider.AnthropicProvider`; tests inject a
  fake provider, so the test suite runs offline and deterministically.
* ``LLMClient`` adds the safety envelope around any provider: a concurrency
  cap (``asyncio.Semaphore`` sized by ``limits.max_concurrent_llm_requests``),
  a per-attempt timeout, bounded retries with exponential backoff for
  transient errors only, and strict JSON parsing into pydantic models.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Protocol, TypeVar

from pydantic import BaseModel, ValidationError

T = TypeVar("T", bound=BaseModel)

MAX_RESPONSE_CHARS = 200_000


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #
class LLMError(RuntimeError):
    """Base class for every LLM failure ARGUS reports."""


class LLMConfigError(LLMError):
    """LLM mode requested but the provider cannot be built (package, credentials)."""


class LLMTransientError(LLMError):
    """Temporary failure (rate limit, overload, network): safe to retry."""


class LLMTimeoutError(LLMTransientError):
    """A single attempt exceeded the client timeout."""


class LLMRefusalError(LLMError):
    """The model declined to answer."""


class LLMResponseError(LLMError):
    """The model answered, but not with the JSON structure we asked for."""


# --------------------------------------------------------------------------- #
# Provider interface
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class LLMRequest:
    system: str
    prompt: str
    max_tokens: int = 4096
    metadata: dict[str, str] = field(default_factory=dict)  # e.g. {"agent": "auditor"}


class LLMProvider(Protocol):
    async def complete(self, request: LLMRequest) -> str:
        """Return the model's text answer or raise an :class:`LLMError`."""
        ...


# --------------------------------------------------------------------------- #
# JSON extraction
# --------------------------------------------------------------------------- #
_FENCE = re.compile(r"^```(?:json)?\s*\n(?P<body>.*?)\n```\s*$", re.DOTALL)


def parse_json_response(text: str, model: type[T]) -> T:
    """Parse a model answer into ``model``.

    Accepts bare JSON or one ```json fenced block. Anything else, including
    prose around the JSON, is rejected: guessing at malformed output is how
    hallucinated findings slip into a security report.
    """
    if len(text) > MAX_RESPONSE_CHARS:
        raise LLMResponseError(f"response too large ({len(text)} chars)")
    body = text.strip()
    if fence := _FENCE.match(body):
        body = fence.group("body").strip()
    try:
        data = json.loads(body)
    except json.JSONDecodeError as exc:
        raise LLMResponseError(f"response is not valid JSON: {exc.msg}") from exc
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        raise LLMResponseError(
            f"response does not match {model.__name__}: {exc.error_count()} error(s)"
        ) from exc


# --------------------------------------------------------------------------- #
# Client
# --------------------------------------------------------------------------- #
@dataclass
class LLMStats:
    calls: int = 0
    attempts: int = 0
    retries: int = 0
    failures: int = 0


class LLMClient:
    def __init__(
        self,
        provider: LLMProvider,
        *,
        max_concurrency: int = 2,
        timeout_s: float = 120.0,
        max_retries: int = 2,
        backoff_base_s: float = 1.0,
        backoff_max_s: float = 30.0,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be >= 1")
        if max_retries < 0 or timeout_s <= 0:
            raise ValueError("max_retries must be >= 0 and timeout_s > 0")
        self.provider = provider
        self.max_concurrency = max_concurrency
        self.timeout_s = timeout_s
        self.max_retries = max_retries
        self.backoff_base_s = backoff_base_s
        self.backoff_max_s = backoff_max_s
        self._sleep = sleep
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self.stats = LLMStats()

    def _backoff(self, attempt: int) -> float:
        return min(self.backoff_base_s * (2**attempt), self.backoff_max_s)

    async def complete(self, request: LLMRequest) -> str:
        """Call the provider under the concurrency cap with timeout and retries."""
        self.stats.calls += 1
        attempt = 0
        while True:
            try:
                async with self._semaphore:  # released while backing off
                    self.stats.attempts += 1
                    try:
                        return await asyncio.wait_for(
                            self.provider.complete(request), timeout=self.timeout_s
                        )
                    except TimeoutError as exc:
                        raise LLMTimeoutError(
                            f"LLM call timed out after {self.timeout_s:g}s"
                        ) from exc
            except LLMTransientError:
                if attempt >= self.max_retries:
                    self.stats.failures += 1
                    raise
                self.stats.retries += 1
                await self._sleep(self._backoff(attempt))
                attempt += 1
            except LLMError:
                self.stats.failures += 1
                raise

    async def complete_json(self, request: LLMRequest, model: type[T]) -> T:
        text = await self.complete(request)
        try:
            return parse_json_response(text, model)
        except LLMResponseError:
            self.stats.failures += 1
            raise
