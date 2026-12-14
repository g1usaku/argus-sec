"""Claude provider for the ARGUS agents (optional: ``pip install -e ".[llm]"``).

The ``anthropic`` SDK is imported lazily, so the deterministic scanner and the
test suite never need it. SDK-level retries are disabled (``max_retries=0``)
because :class:`argus.agents.client.LLMClient` owns retries, timeouts and the
concurrency cap for every provider; retrying in two layers would multiply calls.
"""

from __future__ import annotations

import os
from typing import Any

from argus.agents.client import (
    LLMConfigError,
    LLMError,
    LLMRefusalError,
    LLMRequest,
    LLMResponseError,
    LLMTimeoutError,
    LLMTransientError,
)

DEFAULT_MODEL = "claude-opus-5-5"
DEFAULT_EFFORT = "medium"
EFFORT_LEVELS = frozenset({"low", "medium", "high", "xhigh", "max"})
FALLBACK_BETA = "server-side-fallback-2026-07-01"


class AnthropicProvider:
    """``LLMProvider`` backed by the Claude Messages API."""

    def __init__(
        self,
        *,
        model: str = DEFAULT_MODEL,
        effort: str = DEFAULT_EFFORT,
        client: Any | None = None,
        api_key: str | None = None,
    ) -> None:
        if effort not in EFFORT_LEVELS:
            raise LLMConfigError(f"unknown effort level {effort!r}")
        self.model = model
        self.effort = effort
        if client is None:
            try:
                import anthropic
            except ImportError as exc:  # pragma: no cover - depends on environment
                raise LLMConfigError(
                    "LLM mode needs the 'anthropic' package: pip install -e \".[llm]\""
                ) from exc
            # Credentials resolve from the environment (ANTHROPIC_API_KEY,
            # ANTHROPIC_AUTH_TOKEN or an `ant auth login` profile) unless a key
            # saved in the user's local ARGUS profile is passed explicitly.
            if api_key:
                client = anthropic.AsyncAnthropic(api_key=api_key, max_retries=0)
            else:
                client = anthropic.AsyncAnthropic(max_retries=0)
        self._client = client

    @classmethod
    def from_env(cls, api_key: str | None = None) -> AnthropicProvider:
        return cls(
            model=os.environ.get("ARGUS_LLM_MODEL", DEFAULT_MODEL),
            effort=os.environ.get("ARGUS_LLM_EFFORT", DEFAULT_EFFORT),
            api_key=api_key,
        )

    async def complete(self, request: LLMRequest) -> str:
        try:
            response = await self._client.beta.messages.create(
                model=self.model,
                max_tokens=request.max_tokens,
                system=request.system,
                messages=[{"role": "user", "content": request.prompt}],
                output_config={"effort": self.effort},
                # On a policy decline, retry server-side on the default fallback model.
                betas=[FALLBACK_BETA],
                fallbacks="default",
            )
        except Exception as exc:  # map SDK errors onto ARGUS's error classes
            raise _map_error(exc) from exc

        if response.stop_reason == "refusal":
            raise LLMRefusalError("model declined to analyse this chunk")
        if response.stop_reason == "max_tokens":
            raise LLMResponseError("model output hit max_tokens (truncated JSON)")
        text = "".join(block.text for block in response.content if block.type == "text")
        if not text.strip():
            raise LLMResponseError("model returned no text")
        return text


def _map_error(exc: Exception) -> LLMError:
    try:
        import anthropic
    except ImportError:  # pragma: no cover
        return LLMError(str(exc))
    if isinstance(exc, anthropic.APITimeoutError):
        return LLMTimeoutError("Claude API request timed out")
    if isinstance(exc, (anthropic.RateLimitError, anthropic.APIConnectionError)):
        return LLMTransientError(type(exc).__name__)
    if isinstance(exc, anthropic.APIStatusError) and exc.status_code >= 500:
        return LLMTransientError(f"Claude API server error {exc.status_code}")
    if isinstance(exc, (anthropic.AuthenticationError, anthropic.PermissionDeniedError)):
        return LLMConfigError("Claude API rejected the credentials")
    return LLMError(f"Claude API error: {type(exc).__name__}")
