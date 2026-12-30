"""Minimal HTTP client that keeps the raw request/response, because the
evidence has to show the exact bytes that were sent and received."""
from __future__ import annotations

import http.client
import ssl
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .scope import assert_in_scope


@dataclass
class Response:
    method: str
    url: str
    request_headers: dict[str, str]
    request_body: bytes
    status: int
    headers: dict[str, str]
    body: bytes
    elapsed_ms: int
    error: str | None = None
    raw_request_line: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    def excerpt(self, limit: int = 1200) -> str:
        text = self.text
        return text if len(text) <= limit else text[:limit] + "\n...[truncated]"

    def as_dict(self, body_limit: int = 4000) -> dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url,
            "request_line": self.raw_request_line,
            "request_headers": self.request_headers,
            "request_body": self.request_body.decode("utf-8", "replace")[:2000],
            "status": self.status,
            "response_headers": self.headers,
            "elapsed_ms": self.elapsed_ms,
            "body_excerpt": self.text[:body_limit],
            "body_bytes": len(self.body),
            "error": self.error,
        }


class RateLimiter:
    """Token bucket so a scan cannot hammer the local target."""

    def __init__(self, per_second: float = 12.0, burst: int = 24):
        self.per_second = per_second
        self.burst = burst
        self._tokens = float(burst)
        self._last = time.monotonic()

    def take(self) -> None:
        now = time.monotonic()
        self._tokens = min(self.burst, self._tokens + (now - self._last) * self.per_second)
        self._last = now
        if self._tokens < 1.0:
            time.sleep((1.0 - self._tokens) / self.per_second)
            self._tokens = 0.0
        else:
            self._tokens -= 1.0


class Budget:
    def __init__(self, max_requests: int = 400):
        self.max_requests = max_requests
        self.used = 0

    def spend(self) -> None:
        if self.used >= self.max_requests:
            raise RuntimeError(f"request budget exhausted ({self.max_requests})")
        self.used += 1


def request(
    method: str,
    url: str,
    *,
    body: bytes | str | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 8.0,
    limiter: RateLimiter | None = None,
    budget: Budget | None = None,
) -> Response:
    assert_in_scope(url)
    if limiter:
        limiter.take()
    if budget:
        budget.spend()

    parts = urlsplit(url)
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    payload = body.encode("utf-8") if isinstance(body, str) else (body or b"")
    hdrs = {"Host": parts.netloc, "User-Agent": "Verity-V3/3.0", "Accept": "*/*"}
    hdrs.update(headers or {})
    if payload and "Content-Length" not in hdrs:
        hdrs["Content-Length"] = str(len(payload))

    conn: http.client.HTTPConnection
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(
            parts.hostname, parts.port or 443, timeout=timeout,
            context=ssl._create_unverified_context(),
        )
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)

    started = time.monotonic()
    raw_line = f"{method} {target} HTTP/1.1"
    try:
        conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
        for key, value in hdrs.items():
            conn.putheader(key, value)
        conn.endheaders(payload or None)
        raw = conn.getresponse()
        data = raw.read()
        elapsed = int((time.monotonic() - started) * 1000)
        # Every Set-Cookie line, kept apart: a joined dict value cannot be
        # split back into cookies, and the session needs each one.
        set_cookies = [value for key, value in raw.getheaders()
                       if key.lower() == "set-cookie"]
        resp = Response(
            method=method, url=url, request_headers=hdrs, request_body=payload,
            status=raw.status,
            headers={k.lower(): v for k, v in raw.getheaders()},
            body=data, elapsed_ms=elapsed, raw_request_line=raw_line,
            extra={"set_cookie": set_cookies},
        )
    except Exception as exc:  # noqa: BLE001 - network errors are data for the agent
        elapsed = int((time.monotonic() - started) * 1000)
        resp = Response(
            method=method, url=url, request_headers=hdrs, request_body=payload,
            status=0, headers={}, body=b"", elapsed_ms=elapsed,
            error=f"{type(exc).__name__}: {exc}", raw_request_line=raw_line,
        )
    finally:
        conn.close()
    return resp
