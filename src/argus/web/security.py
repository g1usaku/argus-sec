"""Browser-facing safeguards for the local API and its web panel.

* **Host guard** (whole app): a page on any website can make the browser send
  requests to ``127.0.0.1`` via DNS rebinding, in which case the ``Host``
  header carries the attacker's domain. Only requests whose ``Host`` is a
  trusted name (loopback by default) are served.
* **Loopback-only panel**: the UI routes answer only clients connecting from
  the loopback interface, even if the API is bound to another address.
* **Security headers**: strict CSP (no inline scripts, no third-party
  origins), no sniffing, no framing, no referrer, no caching.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

DEFAULT_TRUSTED_HOSTS: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")
ANY_HOST = "*"

CONTENT_SECURITY_POLICY = "; ".join(
    (
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self'",
        "connect-src 'self'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    )
)

PANEL_HEADERS: dict[str, str] = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def normalize_host(value: str) -> str:
    """``"LocalHost:8000"`` -> ``"localhost"``, ``"[::1]:8000"`` -> ``"::1"``."""
    value = value.strip().lower()
    if value.startswith("["):  # IPv6 literal, optionally with a port
        end = value.find("]")
        return value[1:end] if end != -1 else ""
    if value.count(":") == 1:  # name or IPv4 with a port
        value = value.split(":", 1)[0]
    return value.rstrip(".")


def is_loopback(client_host: str | None) -> bool:
    if not client_host:
        return False
    try:
        return ipaddress.ip_address(client_host).is_loopback
    except ValueError:
        return False


def is_loopback_request(request: Request) -> bool:
    return request.client is not None and is_loopback(request.client.host)


class HostGuard:
    """Pure ASGI middleware: reject HTTP requests whose Host is not trusted."""

    def __init__(self, app: ASGIApp, trusted_hosts: Iterable[str]) -> None:
        self.app = app
        self.trusted = frozenset(normalize_host(h) for h in trusted_hosts if h.strip())

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and ANY_HOST not in self.trusted:
            host = ""
            for name, value in scope.get("headers", ()):
                if name == b"host":
                    host = value.decode("latin-1")
                    break
            if normalize_host(host) not in self.trusted:
                response = JSONResponse(status_code=400, content={"detail": "invalid host header"})
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


def install_host_guard(app: FastAPI, trusted_hosts: Iterable[str]) -> None:
    app.add_middleware(HostGuard, trusted_hosts=tuple(trusted_hosts))
