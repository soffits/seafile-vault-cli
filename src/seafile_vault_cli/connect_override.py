from __future__ import annotations

import logging
import ssl
import time
from collections.abc import Callable, Sequence
from types import TracebackType
from typing import TextIO
from urllib.parse import urlparse

import httpx

LOGGER = logging.getLogger("seafile_vault_cli.connect")
CONNECT_TIMEOUT = 3.0
RETRY_AFTER = 60.0
DEFAULT_PORTS = {"http": 80, "https": 443}


class _NoteHandler(logging.StreamHandler):
    pass


def enable_notes(stream: TextIO) -> None:
    package_logger = logging.getLogger("seafile_vault_cli")
    for handler in [h for h in package_logger.handlers if isinstance(h, _NoteHandler)]:
        package_logger.removeHandler(handler)
    handler = _NoteHandler(stream)
    handler.setFormatter(logging.Formatter("seafile-vault: %(message)s"))
    package_logger.addHandler(handler)
    package_logger.setLevel(logging.DEBUG)
    package_logger.propagate = False


def _tls_failure(exc: BaseException) -> bool:
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, ssl.SSLError):
            return True
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return False


class ConnectOverrideTransport(httpx.BaseTransport):
    def __init__(
        self,
        server_url: str,
        addresses: Sequence[str],
        *,
        inner: httpx.BaseTransport | None = None,
        connect_timeout: float = CONNECT_TIMEOUT,
        retry_after: float = RETRY_AFTER,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        parsed = urlparse(server_url)
        self._scheme = parsed.scheme
        self._host = (parsed.hostname or "").lower()
        self._port = parsed.port or DEFAULT_PORTS[parsed.scheme]
        self._addresses = tuple(addresses)
        self._inner = inner if inner is not None else httpx.HTTPTransport()
        self._connect_timeout = connect_timeout
        self._retry_after = retry_after
        self._clock = clock
        self._failed_at: dict[str, float] = {}

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if self._targets_server(request.url):
            failed = False
            for address in self._usable_addresses():
                try:
                    return self._inner.handle_request(self._via(request, address))
                except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                    if _tls_failure(exc):
                        raise
                    failed = True
                    self._failed_at[address] = self._clock()
                    LOGGER.debug("connect address %s for %s did not answer (%s: %s)", address, self._host, type(exc).__name__, exc)
            if failed:
                LOGGER.debug("using the public route to %s", self._host)
        return self._inner.handle_request(request)

    def close(self) -> None:
        self._inner.close()

    def __enter__(self) -> ConnectOverrideTransport:
        self._inner.__enter__()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None = None,
        exc_value: BaseException | None = None,
        traceback: TracebackType | None = None,
    ) -> None:
        self._inner.__exit__(exc_type, exc_value, traceback)

    def _targets_server(self, url: httpx.URL) -> bool:
        return url.scheme == self._scheme and url.host.lower() == self._host and (url.port or DEFAULT_PORTS[url.scheme]) == self._port

    def _usable_addresses(self) -> list[str]:
        now = self._clock()
        return [a for a in self._addresses if a not in self._failed_at or now - self._failed_at[a] >= self._retry_after]

    def _via(self, request: httpx.Request, address: str) -> httpx.Request:
        extensions = dict(request.extensions)
        if request.url.scheme == "https":
            extensions["sni_hostname"] = request.url.raw_host.decode("ascii")
        timeout = dict(extensions.get("timeout") or {})
        connect = timeout.get("connect")
        timeout["connect"] = self._connect_timeout if connect is None else min(connect, self._connect_timeout)
        extensions["timeout"] = timeout
        return httpx.Request(
            request.method,
            request.url.copy_with(host=address),
            headers=request.headers,
            stream=request.stream,
            extensions=extensions,
        )
