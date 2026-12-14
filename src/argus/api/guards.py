"""Request guards shared by the panel-only endpoints under ``/api/v1``.

* read:  the panel is enabled (``ARGUS_API_ENABLE_UI=1``) and the client is on
  the loopback interface;
* write: additionally the ``X-Argus-Client: panel`` header and, if the browser
  sends an ``Origin``, a trusted one. A custom header cannot be sent
  cross-origin without a CORS preflight, which this server never grants, so
  another web page open in the same browser cannot change settings.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from fastapi import Request

from argus.api.paths import ApiError
from argus.web.security import ANY_HOST, is_loopback_request, normalize_host

CLIENT_HEADER = "x-argus-client"
CLIENT_HEADER_VALUE = "panel"


@dataclass(frozen=True)
class PanelGuards:
    read: Callable[[Request], None]
    write: Callable[[Request], None]


def make_guards(*, ui_enabled: bool, trusted_hosts: Iterable[str]) -> PanelGuards:
    trusted = frozenset(normalize_host(h) for h in trusted_hosts if h.strip())

    def guard_read(request: Request) -> None:
        if not ui_enabled:
            raise ApiError(403, "web panel endpoints are disabled (ARGUS_API_ENABLE_UI=0)")
        if not is_loopback_request(request):
            raise ApiError(403, "the web panel is only available from this computer")

    def guard_write(request: Request) -> None:
        guard_read(request)
        if request.headers.get(CLIENT_HEADER, "").strip().lower() != CLIENT_HEADER_VALUE:
            raise ApiError(403, "missing X-Argus-Client header")
        origin = request.headers.get("origin")
        if origin is not None and ANY_HOST not in trusted:
            host = urlsplit(origin).netloc if "://" in origin else ""
            if normalize_host(host) not in trusted:
                raise ApiError(403, "cross-origin requests are not allowed")

    return PanelGuards(read=guard_read, write=guard_write)
