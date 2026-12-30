"""Aggressive black-box fuzzer.

It knows nothing about the source: it takes a URL, a route list and
optionally a token, then hammers every route with every method and a small
payload matrix. Every attempt is logged and gets one of four labels:

    SUCCESS        a marker in the response proves the payload worked
    BLOCKED        the app refused (401/403) on a route that exists
    NOT_TESTABLE   the route or the row it needs is not reachable (404/405/500)
    ERROR          5xx raised by an injection payload (worth a human look)

Budgets keep it bounded: max attempts per route, a global cap, and a
per-request timeout.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .csrf import Session, is_csrf_rejection
from .scope import assert_in_scope

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")

PAYLOADS = {
    "sqli": ["' OR '1'='1", "1' OR 1=1-- ", "1 AND 1=2", "0' OR '0'='0"],
    "xss": ["<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>"],
    "cmdi": [";id", "|id", "`id`"],
    "traversal": ["../../../../../../etc/passwd", "..%2f..%2f..%2fetc%2fpasswd"],
    "number": ["-1", "0", "999999999", "0.01", "-0.01", "1e9"],
    "shape": ["", "null", "[]", "{}", "true"],
}

SQL_ERROR = re.compile(r"SQLSTATE|syntax error|unterminated|near \"|sqlite3?\.|mysqli|pg_query", re.I)
STACK = re.compile(r"Whoops|Stack trace|Illuminate\\\\|vendor/laravel", re.I)
CMDI = re.compile(r"uid=\d+\(")
PASSWD = re.compile(r"root:x:0:0")


def _request(method: str, url: str, data: bytes | None, headers: dict[str, str],
             timeout: float, session: Session | None = None) -> dict[str, Any]:
    assert_in_scope(url)
    if session is not None and method not in ("GET", "HEAD"):
        # A POST without the app's own token dies at the form guard and its
        # 419 says nothing about the route under test.
        parts = urllib.parse.urlsplit(url)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        resp = session.request(method, path, (data or b"").decode("utf-8", "replace"),
                               headers=headers)
        return {"status": resp.status, "body": resp.text[:4000], "ms": resp.elapsed_ms,
                "headers": dict(resp.headers), "csrf_blocked": bool(is_csrf_rejection(resp))}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(4000).decode("utf-8", "replace")
            return {"status": resp.status, "body": body,
                    "ms": int((time.time() - started) * 1000),
                    "headers": dict(resp.headers)}
    except urllib.error.HTTPError as exc:
        body = exc.read(4000).decode("utf-8", "replace")
        return {"status": exc.code, "body": body, "ms": int((time.time() - started) * 1000),
                "headers": dict(exc.headers or {})}
    except Exception as exc:  # noqa: BLE001
        return {"status": 0, "body": "", "error": f"{type(exc).__name__}: {exc}", "ms": 0,
                "headers": {}}


def classify(attempt: dict[str, Any]) -> tuple[str, str]:
    status = attempt["status"]
    body = attempt["body"]
    if CMDI.search(body):
        return "SUCCESS", "command output in the response"
    if PASSWD.search(body):
        return "SUCCESS", "file content from outside the web root"
    if attempt["payload_kind"] in ("sqli",) and SQL_ERROR.search(body):
        return "SUCCESS", "SQL error text returned to the caller"
    if attempt["payload_kind"] == "xss" and attempt["payload"] in body:
        return "SUCCESS", "payload reflected unescaped"
    if STACK.search(body) and attempt["payload_kind"] in ("sqli", "shape"):
        return "SUCCESS", "framework stack trace returned"
    if status in (401, 403):
        return "BLOCKED", f"refused with {status}"
    if status == 419:
        return "NOT_TESTABLE", "CSRF guard refused the request (tool gap, not a protection)"
    if status in (404, 405):
        return "NOT_TESTABLE", f"route/method not there ({status})"
    if status == 0:
        return "NOT_TESTABLE", attempt.get("error", "no response")
    if status >= 500:
        return "ERROR", f"server error {status} on this payload"
    return "NO_FINDING", f"answered {status} without a proof marker"


def fuzz(base_url: str, routes: list[dict[str, Any]], token: str = "",
         max_per_route: int = 6, global_cap: int = 600, timeout: float = 8.0,
         out_path: str = "") -> dict[str, Any]:
    """routes: [{'method': 'GET', 'uri': '/api/faq'}, ...]"""
    headers = {"User-Agent": "Verity-V3/3.0", "Accept": "*/*"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    attempts: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    started = time.time()
    session = Session(base_url, timeout=timeout)

    for route in routes:
        uri = route.get("uri") or route.get("path") or ""
        if not uri.startswith("/"):
            uri = "/" + uri
        uri = re.sub(r"\{[^}]+\}", "1", uri)
        route_attempts = 0
        for method in METHODS:
            if route_attempts >= max_per_route or len(attempts) >= global_cap:
                break
            for kind, payloads in PAYLOADS.items():
                if route_attempts >= max_per_route or len(attempts) >= global_cap:
                    break
                payload = payloads[0]
                if method in ("GET", "DELETE"):
                    url = f"{base_url}{uri}?id={urllib.parse.quote(payload)}&q={urllib.parse.quote(payload)}"
                    data = None
                else:
                    body = {"id": payload, "q": payload, "amount": payload, "qty": payload}
                    data = urllib.parse.urlencode(body).encode()
                result = _request(method, url if method in ("GET", "DELETE") else base_url + uri,
                                  data, headers, timeout, session=session)
                label, reason = classify({**result, "payload_kind": kind, "payload": payload})
                attempts.append({"route": uri, "method": method, "payload_kind": kind,
                                 "payload": payload, "status": result["status"],
                                 "label": label, "reason": reason,
                                 "body": result["body"][:600], "ms": result["ms"]})
                counts[label] = counts.get(label, 0) + 1
                route_attempts += 1

    report = {
        "base_url": base_url,
        "routes_tested": len(routes),
        "attempts": len(attempts),
        "counts": counts,
        "elapsed_s": round(time.time() - started, 1),
        "successes": [a for a in attempts if a["label"] == "SUCCESS"],
        "errors": [a for a in attempts if a["label"] == "ERROR"][:20],
        "log": attempts,
    }
    if out_path:
        os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False)
    return report
