"""Cookies and CSRF tokens: make every POST look like a real browser POST.

A framework's form guard is not the control the duel is measuring. When a
POST comes back 419 (Laravel), or "CSRF token mismatch", the request never
reached the application logic, so the attempt proves nothing about the app
and nothing about its protection. Before this module the duel posted with a
bare body, so 14 of 22 attempts died at the CSRF guard and were reported as
"FAILED", which reads like the app was safe.

This module keeps the session cookie and presents the token the page handed
out, retries once when the guard still refuses (the token may have been
rotated), and records how many requests the guard blocked anyway, so the
report can say "not tested" instead of "no protection".
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote, unquote

from .httpc import Budget, RateLimiter, Response, request

# Field names a server-side form guard uses for its token.
FORM_FIELDS = ("_token", "_csrf", "csrf_token", "csrfmiddlewaretoken", "authenticity_token")
# <meta name="..." content="..."> names that carry a token.
META_NAMES = ("csrf-token", "csrf-param", "_csrf", "csrf_token", "csrfmiddlewaretoken")

_META_RE = re.compile(r"<meta\b[^>]*>", re.I)
_INPUT_RE = re.compile(r"<input\b[^>]*>", re.I)
_ATTR_RE = re.compile(
    r"""([a-zA-Z_:][-\w:.]*)\s*=\s*"([^"]*)\""""
    r"""|([a-zA-Z_:][-\w:.]*)\s*=\s*'([^']*)'"""
)

CSRF_TEXT = re.compile(r"csrf token mismatch|419 page expired|verifycsrftoken|csrf_token_invalid",
                       re.I)


def _attrs(tag: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for match in _ATTR_RE.finditer(tag):
        if match.group(1):
            out[match.group(1).lower()] = match.group(2)
        else:
            out[match.group(3).lower()] = match.group(4)
    return out


def find_token(html: str) -> tuple[str, str]:
    """(field_name, token) from a rendered page; ("", "") when there is none."""
    for tag in _META_RE.findall(html or ""):
        attrs = _attrs(tag)
        name = (attrs.get("name") or attrs.get("property") or "").lower()
        if name in META_NAMES and attrs.get("content"):
            return "_token", attrs["content"]
    for tag in _INPUT_RE.findall(html or ""):
        attrs = _attrs(tag)
        name = (attrs.get("name") or "").lower()
        if name in FORM_FIELDS and attrs.get("value"):
            return name, attrs["value"]
    return "", ""


def is_csrf_rejection(resp: Response | None) -> str:
    """Why a response means "the guard refused it", or "" when it does not."""
    if resp is None:
        return ""
    if resp.status == 419:
        return "419 CSRF rejection: the request never reached the application logic"
    if resp.status in (400, 403) and CSRF_TEXT.search(resp.text or ""):
        return f"{resp.status} CSRF rejection: the request never reached the application logic"
    return ""


class CookieJar:
    """Just enough of a cookie jar: one value per name, per host."""

    def __init__(self) -> None:
        self._jar: dict[str, str] = {}

    def update(self, resp: Response) -> None:
        for raw in (resp.extra.get("set_cookie") or []):
            head = raw.split(";", 1)[0].strip()
            if "=" not in head:
                continue
            name, value = head.split("=", 1)
            name, value = name.strip(), value.strip()
            if not name:
                continue
            low = raw.lower()
            if value == "" or "max-age=0" in low:
                self._jar.pop(name, None)
                continue
            self._jar[name] = value

    def get(self, name: str) -> str:
        return self._jar.get(name, "")

    def header(self) -> str:
        return "; ".join(f"{name}={value}" for name, value in self._jar.items())

    def as_dict(self) -> dict[str, str]:
        return dict(self._jar)


class Session:
    """One browser-like client: cookies, a CSRF token, and one retry."""

    def __init__(self, base_url: str, limiter: RateLimiter | None = None,
                 budget: Budget | None = None, timeout: float = 8.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.limiter = limiter
        self.budget = budget
        self.timeout = timeout
        self.jar = CookieJar()
        self.field = ""
        self.token = ""
        self.stats: dict[str, int] = {"requests": 0, "warmups": 0,
                                      "token_retries": 0, "csrf_blocked": 0}
        self._warmed: set[str] = set()

    # ------------------------------------------------------------------ plumbing
    def _abs(self, path: str) -> str:
        return path if path.startswith("http") else self.base_url + path

    def _send(self, method: str, path: str, body: bytes | str | None,
              headers: dict[str, str] | None) -> Response:
        hdrs: dict[str, str] = {}
        cookie = self.jar.header()
        if cookie:
            hdrs["Cookie"] = cookie
        hdrs["Referer"] = self._abs(path)
        if self.token:
            hdrs["X-CSRF-TOKEN"] = self.token
            xsrf = self.jar.get("XSRF-TOKEN")
            if xsrf:
                hdrs["X-XSRF-TOKEN"] = unquote(xsrf)
        for key, value in (headers or {}).items():
            if value:
                hdrs[key] = value
        resp = request(method, self._abs(path), body=body, headers=hdrs,
                       timeout=self.timeout, limiter=self.limiter, budget=self.budget)
        self.stats["requests"] += 1
        self.jar.update(resp)
        return resp

    def _learn(self, resp: Response) -> None:
        if resp.status == 200:
            field, token = find_token(resp.text)
            if token:
                self.field, self.token = field, token
        if not self.token:
            xsrf = self.jar.get("XSRF-TOKEN")
            if xsrf:
                self.field = self.field or "_token"
                self.token = unquote(xsrf)

    def warm(self, path: str, force: bool = False) -> None:
        """Fetch a page so the jar and the token come from the app itself."""
        if not force and path in self._warmed:
            return
        self.stats["warmups"] += 1
        for candidate in (path, "/"):
            resp = self._send("GET", candidate, None, None)
            self._warmed.add(candidate)
            if resp.status == 200:
                self._learn(resp)
            if self.token:
                return

    def _with_token(self, body: str) -> str:
        if not self.token:
            return body
        field = self.field or "_token"
        pairs = [pair for pair in (body or "").split("&") if pair]
        pairs = [pair for pair in pairs if pair.split("=", 1)[0] != field]
        pairs.append(f"{field}={quote(self.token, safe='')}")
        return "&".join(pairs)

    # ------------------------------------------------------------------- requests
    def get(self, path: str, headers: dict[str, str] | None = None) -> Response:
        resp = self._send("GET", path, None, headers)
        self._learn(resp)
        return resp

    def post(self, path: str, body: str | bytes = "",
             content_type: str = "application/x-www-form-urlencoded",
             headers: dict[str, str] | None = None) -> Response:
        return self.request("POST", path, body, headers=headers, content_type=content_type)

    def request(self, method: str, path: str, body: str | bytes = "",
                headers: dict[str, str] | None = None,
                content_type: str | None = None) -> Response:
        method = method.upper()
        if method in ("GET", "HEAD"):
            return self.get(path, headers=headers)
        ctype = content_type or (headers or {}).get("Content-Type") \
            or "application/x-www-form-urlencoded"
        form = "x-www-form-urlencoded" in ctype.lower()
        if not self.token:
            self.warm(path)
        payload: str | bytes = self._with_token(body if isinstance(body, str) else "") \
            if form else body
        hdrs = {"Content-Type": ctype, **(headers or {})}
        resp = self._send(method, path, payload, hdrs)
        if is_csrf_rejection(resp):
            # The token may have rotated with the session: fetch a fresh one.
            self.stats["token_retries"] += 1
            self.token = ""
            self.warm(path, force=True)
            payload = self._with_token(body if isinstance(body, str) else "") if form else body
            resp = self._send(method, path, payload, hdrs)
        if is_csrf_rejection(resp):
            self.stats["csrf_blocked"] += 1
        return resp

    def summary(self) -> dict[str, Any]:
        return {**self.stats, "has_token": bool(self.token),
                "token_field": self.field, "cookies": sorted(self.jar.as_dict())}
