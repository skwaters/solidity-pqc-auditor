"""Checks that every request must pass before the API does any work.

The API runs on its owner's machine. It can read local files and, in ``full``
mode, spend the owner's LLM budget, so a request is refused unless it plainly
comes from that machine:

* ``Host`` must be a local name. A web page that rebinds its own DNS name to
  ``127.0.0.1`` still sends its own name here.
* ``Origin``, which a browser adds to every cross-site request, must be a local
  origin when present.
* A ``POST`` must declare ``application/json``. A browser cannot send that across
  sites without asking first, and the answer to that question is no.
* The body must fit in ``MAX_REQUEST_BYTES``. It is read here, so the limit holds
  whether or not the size was declared.

This is a plain ASGI middleware with no framework state.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence

from starlette.datastructures import Headers
from starlette.types import ASGIApp, Message, Receive, Scope, Send

LOCAL_HOSTS: tuple[str, ...] = ("127.0.0.1", "localhost", "[::1]")
"""Host names, without a port, that reach this machine only."""

LOCAL_ORIGIN_PATTERN = r"https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?"
"""A page served from this machine, on any port."""

MAX_REQUEST_BYTES = 8 * 1024 * 1024
"""Largest request body read.

The longest accepted ``source`` is 1,000,000 characters, and JSON can spend up to
six bytes on one character.
"""

_BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})
_JSON_MEDIA_TYPE = "application/json"
_LOCAL_ORIGIN = re.compile(LOCAL_ORIGIN_PATTERN)
_DECIMAL = re.compile(r"[0-9]+")


def host_name(host_header: str) -> str:
    """The host of a ``Host`` header in lower case, without its port."""
    host = host_header.strip().lower()
    if host.startswith("["):
        end = host.find("]")
        return host[: end + 1] if end != -1 else host
    return host.split(":", 1)[0]


def is_local_origin(origin: str) -> bool:
    """True when ``origin`` is a page served from this machine."""
    return _LOCAL_ORIGIN.fullmatch(origin) is not None


def media_type(content_type: str) -> str:
    """The media type of a ``Content-Type`` header in lower case, without parameters."""
    return content_type.split(";", 1)[0].strip().lower()


class RequestGuardMiddleware:
    """Refuse a request that is not local, not JSON or too large."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        allowed_hosts: Sequence[str] = LOCAL_HOSTS,
        max_request_bytes: int = MAX_REQUEST_BYTES,
    ) -> None:
        if max_request_bytes < 0:
            raise ValueError("max_request_bytes must not be negative")
        self._app = app
        self._allowed_hosts = frozenset(host.lower() for host in allowed_hosts)
        self._max_request_bytes = max_request_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        refusal = self._refusal(str(scope.get("method", "")), headers)
        if refusal is not None:
            await _respond(send, *refusal)
            return
        body = await self._read_body(receive)
        if body is None:
            await _respond(send, 413, "request body is too large")
            return
        await self._app(scope, _replay(body, receive), send)

    def _refusal(self, method: str, headers: Headers) -> tuple[int, str] | None:
        """The status and reason to refuse with, judged from the headers alone."""
        if host_name(headers.get("host", "")) not in self._allowed_hosts:
            return 400, "host is not allowed"
        origin = headers.get("origin")
        if origin is not None and not is_local_origin(origin):
            return 403, "origin is not allowed"
        if method in _BODY_METHODS and media_type(headers.get("content-type", "")) != (
            _JSON_MEDIA_TYPE
        ):
            return 415, "content type must be application/json"
        declared = headers.get("content-length")
        if declared is not None:
            if _DECIMAL.fullmatch(declared.strip()) is None:
                return 400, "content length is not a number"
            if int(declared) > self._max_request_bytes:
                return 413, "request body is too large"
        return None

    async def _read_body(self, receive: Receive) -> bytes | None:
        """The whole request body, or ``None`` once it passes the size limit."""
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] != "http.request":
                # The client went away before sending the whole body.
                return b"".join(chunks)
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self._max_request_bytes:
                return None
            chunks.append(chunk)
            if not message.get("more_body", False):
                return b"".join(chunks)


def _replay(body: bytes, receive: Receive) -> Receive:
    """A ``receive`` that gives ``body`` once, then whatever the client sends next."""
    sent = False

    async def replayed() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replayed


async def _respond(send: Send, status: int, detail: str) -> None:
    """Send a small JSON error in the shape the API's other errors have."""
    payload = json.dumps({"detail": detail}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(payload)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": payload})
