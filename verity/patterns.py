"""Apply the published-research patterns to a live target.

Each probe answers one of: SUCCESS (with the marker), BLOCKED, NOT_TESTABLE
(with the reason). The pattern it comes from is recorded with the result, so
the report can show the thinking, not just the finding.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .csrf import Session, is_csrf_rejection
from .scope import assert_in_scope

HERE = os.path.dirname(os.path.abspath(__file__))
METHODOLOGY = os.path.join(os.path.dirname(HERE), "knowledge", "methodology.json")


def load_methodology() -> dict[str, Any]:
    try:
        with open(METHODOLOGY, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError):
        return {"sources": [], "patterns": []}


_SESSIONS: dict[str, Session] = {}


def _session_for(base: str) -> Session:
    if base not in _SESSIONS:
        _SESSIONS[base] = Session(base, timeout=12.0)
    return _SESSIONS[base]


def _call(base: str, method: str, path: str, data: dict | None = None,
          headers: dict | None = None, json_body: Any = None, timeout: float = 12.0) -> dict:
    url = base + path
    assert_in_scope(url)
    if method.upper() not in ("GET", "HEAD"):
        # The app's own token and cookie: without them a guarded POST comes
        # back 419 and the probe never reaches the logic it is testing.
        session = _session_for(base)
        if json_body is not None:
            body = json.dumps(json_body)
            content_type = "application/json"
        else:
            body = urllib.parse.urlencode(data or {})
            content_type = "application/x-www-form-urlencoded"
        started = time.time()
        resp = session.request(method, path, body, headers={**(headers or {}),
                                                            "Accept": "application/json"},
                               content_type=content_type)
        return {"status": resp.status, "body": resp.text[:3000],
                "ms": int((time.time() - started) * 1000),
                "csrf_blocked": bool(is_csrf_rejection(resp))}
    hdrs = {"User-Agent": "Verity-V3/3.0", "Accept": "application/json"}
    hdrs.update(headers or {})
    body = None
    if json_body is not None:
        body = json.dumps(json_body).encode()
        hdrs["Content-Type"] = "application/json"
    elif data is not None:
        body = urllib.parse.urlencode(data).encode()
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"status": resp.status, "body": resp.read(3000).decode("utf-8", "replace"),
                    "ms": int((time.time() - started) * 1000)}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "body": exc.read(3000).decode("utf-8", "replace"),
                "ms": int((time.time() - started) * 1000)}
    except Exception as exc:  # noqa: BLE001
        return {"status": 0, "body": "", "error": f"{type(exc).__name__}: {exc}", "ms": 0}


def _label(status: int, success: bool, reason: str) -> tuple[str, str]:
    if success:
        return "SUCCESS", reason
    if "no impact" in reason:
        return "NO_FINDING", reason
    if status == 419:
        return "NOT_TESTABLE", "CSRF guard refused the request (tool gap, not a protection)"
    if status in (401, 403):
        return "BLOCKED", f"refused with {status}"
    if status in (404, 405) or status == 0:
        return "NOT_TESTABLE", f"endpoint/row not reachable ({status})"
    if status >= 500:
        return "NOT_TESTABLE", f"server error {status} — the flow itself is broken"
    return "BLOCKED", f"answered {status} without the effect"


def run(base_url: str, token: str = "", user: tuple[str, str] | None = None,
        out_path: str = "") -> dict[str, Any]:
    methodology = load_methodology()
    auth = {"Authorization": f"Bearer {token}"} if token else {}
    results: list[dict[str, Any]] = []
    target_hint = "comment"

    def add(pattern_id: str, target: str, status: int, success: bool, reason: str, extra: dict):
        label, why = _label(status, success, reason)
        results.append({"pattern": pattern_id, "target": target, "label": label,
                        "reason": why, "status": status, "evidence": extra})

    # 1) ordering-assumption: place an order with no cart
    resp = _call(base_url, "POST", "/api/user/make-order",
                 {"payment_method": "cod", "message": "cdx"}, headers=auth)
    created = resp["status"] in (200, 201) and "order" in resp["body"].lower()
    add("ordering-assumption", "POST /api/user/make-order with an empty cart",
        resp["status"], created, "order created without the cart step",
        {"body": resp["body"][:400]})

    # 2) field-immutability: try to set privileged fields at registration
    email = f"cdx{int(time.time())}@example.test"
    resp = _call(base_url, "POST", "/api/store-register", {
        "name": "cdx", "user_name": f"cdx{int(time.time())}", "email": email,
        "password": "Cdx!Pass123", "password_confirmation": "Cdx!Pass123",
        "role": "admin", "status": 1, "email_verified": 1, "balance": 9999,
    })
    accepted = resp["status"] in (200, 201) and "access_token" in resp["body"]
    add("field-immutability", "POST /api/store-register with role=admin",
        resp["status"], accepted, "privileged fields accepted at registration",
        {"body": resp["body"][:400]})

    # 3) atomicity: two identical state-changing requests at the same instant
    def fire(bucket: list):
        bucket.append(_call(base_url, "POST", "/api/store-blog-comment/1",
                            {"name": "cdx", "email": "cdx@example.test", "comment": "race-probe"},
                            headers=auth))

    both: list[dict] = []
    threads = [threading.Thread(target=fire, args=(both,)) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    ok = [r for r in both if r["status"] in (200, 201)]
    single_use = any(word in target_hint for word in
                     ("coupon", "withdraw", "vote", "claim", "redeem", "transfer"))
    add("atomicity", "POST /api/store-blog-comment/1 twice concurrently",
        ok[0]["status"] if ok else (both[0]["status"] if both else 0),
        len(ok) == 2 and single_use,
        "both concurrent requests were accepted"
        + ("" if single_use else " (not a single-use action, so no impact)"),
        {"statuses": [r["status"] for r in both], "single_use": single_use})

    # 4) single-point-sanitisation: same payload, different content type
    payload = "<script>alert('cdx')</script>"
    form = _call(base_url, "POST", "/api/store-blog-comment/1",
                 {"name": "cdx", "email": "cdx@example.test", "comment": payload}, headers=auth)
    as_json = _call(base_url, "POST", "/api/store-blog-comment/1",
                    headers={**auth, "Content-Type": "application/json"},
                    json_body={"name": "cdx", "email": "cdx@example.test", "comment": payload})
    listing = _call(base_url, "GET", "/api/blog-comment-list/1", headers=auth)
    reflected = payload in listing["body"]
    add("single-point-sanitisation", "comment payload as form vs JSON",
        listing["status"], reflected, "payload survived into the listing",
        {"form_status": form["status"], "json_status": as_json["status"],
         "listing_status": listing["status"]})

    # 5) role-confusion: low-privilege token on an admin route
    resp = _call(base_url, "GET", "/admin/dashboard", headers=auth)
    add("role-confusion", "GET /admin/dashboard with a customer token",
        resp["status"], resp["status"] == 200 and "dashboard" in resp["body"].lower(),
        "admin page rendered for a customer token", {"body": resp["body"][:200]})

    report = {"base_url": base_url, "methodology_sources": methodology.get("sources", []),
              "patterns_available": [p["id"] for p in methodology.get("patterns", [])],
              "results": results,
              "counts": {label: len([r for r in results if r["label"] == label])
                         for label in ("SUCCESS", "BLOCKED", "NOT_TESTABLE", "NO_FINDING")}}
    if out_path:
        os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False)
    return report
