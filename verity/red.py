"""The red team.

Two profiles share one engine:
  * whitebox  - reads the source, runs static rules, resolves advisories
  * blackbox  - no source at all; only HTTP and a browser

Both only ever produce AttemptResults; the verifier decides the verdict.
"""
from __future__ import annotations

import os
import time
from typing import Any

from . import deps as deps_mod
from . import exploits, recon, static
from .context import RunContext
from .evidence import Evidence, Finding
from .exploits import ATTACKS, SEVERITY, TITLES
from .verify import verify

STATIC_TO_ATTACK = {
    "sqli": ["sqli_login", "sqli_error"],
    "cmdi": ["cmdi"],
    "traversal": ["traversal"],
    "deser": ["deser"],
    "xss": ["xss"],
    "info_leak": ["info_leak"],
    "weak_reset": ["weak_reset"],
    "session_fixation": ["session_fixation"],
    "cookie_flags": ["cookie_flags"],
    "idor": ["idor"],
    "verbose_error": ["sqli_error"],
}

ROUTE_HINTS = {
    "sqli_login": (("/login",), "path"),
    "sqli_error": (("/login",), "path"),
    "xss": (("/search",), "path"),
    "traversal": (("/download", "/file", "/export"), "path"),
    "cmdi": (("/ping", "/tools", "/diagnostic"), "path"),
    "idor": (("/api/orders", "/orders"), "path"),
    "deser": (("/import", "/upload", "/cart"), "path"),
    "info_leak": (("/debug", "/env", "/status"), "path"),
    "weak_reset": (("/account/reset", "/reset", "/forgot"), "path"),
    "session_fixation": (("/login",), "path"),
    "cookie_flags": (("/login",), "path"),
    "price_tampering": (("/checkout",), "path"),
    "negative_qty": (("/checkout",), "path"),
    "no_rate_limit": (("/login",), "path"),
    "authz_matrix": (("/admin",), "path"),
}


def route_path(routes: list[dict[str, Any]], needles: tuple[str, ...]) -> str | None:
    for route in routes:
        path = route["path"]
        for needle in needles:
            if needle in path and "<" not in path:
                return path
    return None


class RedAgent:
    def __init__(self, ctx: RunContext, name: str, source_access: bool):
        self.ctx = ctx
        self.name = name
        self.source_access = source_access
        self.routes: list[dict[str, Any]] = []
        self.static_candidates: list[dict[str, Any]] = []
        self.discovered: dict[str, Any] = {}

    # ------------------------------------------------------------------ planning
    def plan(self) -> list[dict[str, Any]]:
        plan: list[dict[str, Any]] = []
        kinds: list[str] = []

        if self.source_access and self.ctx.project_dir:
            files = recon.list_files(self.ctx.project_dir)
            scan = static.scan(self.ctx.project_dir)
            self.static_candidates = scan["candidates"]
            self.routes = recon.detect_routes(self.ctx.project_dir, files)
            for candidate in self.static_candidates:
                for kind in STATIC_TO_ATTACK.get(candidate["kind"], []):
                    if kind not in kinds:
                        kinds.append(kind)
            # published advisories for pinned dependencies
            deps = recon.parse_dependencies(self.ctx.project_dir, files)
            cache = os.path.join(self.ctx.run_dir, "osv-cache.json")
            advisories = deps_mod.collect(deps, cache_path=cache)
            self.ctx.advisories = advisories["advisories"]
            self.discovered["advisories"] = {
                "queried": advisories["queried"],
                "unpinned": advisories["unpinned"],
                "errors": advisories["errors"],
                "count": len(advisories["advisories"]),
            }
            for advisory in advisories["with_exploit_template"]:
                if "deser" not in kinds:
                    kinds.append("deser")
        else:
            self.routes = [{"method": "GET", "path": path, "file": "", "line": 0}
                           for path in self.discovered.get("paths", [])]

        # every attack we know how to run, if the target exposes a route for it
        for kind in ATTACKS:
            if kind in kinds:
                continue
            needles, _ = ROUTE_HINTS.get(kind, ((), ""))
            if route_path(self.routes, needles):
                kinds.append(kind)

        for kind in kinds:
            needles, _ = ROUTE_HINTS.get(kind, ((), ""))
            path = route_path(self.routes, needles)
            kwargs: dict[str, Any] = {}
            if path and kind not in ("idor", "deser"):
                if kind in ("sqli_login", "sqli_error", "session_fixation", "cookie_flags"):
                    kwargs["path"] = path
                elif kind == "xss":
                    kwargs["path"] = path
                elif kind in ("traversal", "cmdi", "info_leak"):
                    kwargs["path"] = path
                elif kind == "weak_reset":
                    kwargs["path"] = path
            if kind == "idor" and path:
                kwargs["path"] = path
            if kind == "deser" and path:
                kwargs["path"] = path
            src = ""
            for route in self.routes:
                if path and route.get("path") == path and route.get("file"):
                    src = f'{route["file"]}:{route.get("line", 0)}'
                    break
            plan.append({"kind": kind, "kwargs": kwargs, "route": path or "",
                         "source": src})
        return plan

    def _login_declares_throttle(self) -> bool:
        """True when the project's own routes already throttle the login POST."""
        root = self.ctx.project_dir or "."
        for sub in ("routes", ""):
            folder = os.path.join(root, sub)
            if not os.path.isdir(folder):
                continue
            for name in os.listdir(folder):
                if not name.endswith(".php"):
                    continue
                try:
                    with open(os.path.join(folder, name), "r", encoding="utf-8",
                              errors="replace") as handle:
                        text = handle.read()
                except OSError:
                    continue
                for line in text.splitlines():
                    if "login" in line and "Route::post" in line and "throttle" in line:
                        return True
        return False

    # ---------------------------------------------------------------- execution
    def sweep(self, round_no: int, plan: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        plan = plan if plan is not None else self.plan()
        confirmed: list[str] = []
        verdicts: dict[str, int] = {}
        for item in plan:
            kind = item["kind"]
            attempt_id = self.ctx.next_attempt_id()
            started = time.time()
            # Declared protection beats an absent 429: if the route already
            # carries throttle middleware, a quiet probe proves nothing.
            if kind == "no_rate_limit" and self._login_declares_throttle():
                self.ctx.log_attempt({
                    "attempt_id": attempt_id, "agent": self.name, "round": round_no,
                    "kind": kind, "label": "login route declares throttle middleware",
                    "verdict": "NOT_TESTABLE",
                    "note": "routes file already applies throttle to the login POST",
                    "at": started,
                })
                continue
            try:
                results = ATTACKS[kind](self.ctx, attempt_id, **item.get("kwargs", {}))
            except Exception as exc:  # noqa: BLE001 - an attack bug must not kill the run
                self.ctx.log_attempt({
                    "attempt_id": attempt_id, "agent": self.name, "round": round_no,
                    "kind": kind, "label": f"{kind} (attack error)", "verdict": "ERROR",
                    "error": f"{type(exc).__name__}: {exc}", "at": started,
                })
                continue
            for result in results:
                verdict = verify(kind, result, self.ctx.store)
                evidence_paths = verdict["artifacts"]
                record = {
                    "attempt_id": attempt_id,
                    "agent": self.name,
                    "round": round_no,
                    "kind": kind,
                    "label": result.label,
                    "route": item.get("route", ""),
                    "source_location": item.get("source", ""),
                    "verdict": verdict["verdict"],
                    "checks": verdict["checks"],
                    "evidence": evidence_paths,
                    "screenshot": result.artifacts.get("screenshot", ""),
                    "request": result.attack.raw_request_line if result.attack else "",
                    "status": result.attack.status if result.attack else 0,
                    "control_status": result.baseline.status if result.baseline else None,
                    "elapsed_ms": result.attack.elapsed_ms if result.attack else 0,
                    "at": started,
                }
                self.ctx.log_attempt(record)
                verdicts[verdict["verdict"]] = verdicts.get(verdict["verdict"], 0) + 1
                if verdict["verdict"] == "CONFIRMED":
                    title_ar, title_en = TITLES.get(kind, (kind, kind))
                    finding = Finding(
                        fid=attempt_id,
                        title_ar=title_ar, title_en=title_en, kind=kind,
                        severity=SEVERITY.get(kind, "medium"),
                        location=result.attack.url if result.attack else "",
                        detail_ar="اتثبتت باستغلال حقيقي على الهدف.",
                        detail_en="Proven with a working exploit against the running target.",
                        verdict="CONFIRMED", checks=verdict["checks"],
                        cve=[a["cve"][0] for a in self.ctx.advisories if a.get("cve")][:3]
                        if kind == "deser" else [],
                    )
                    try:
                        finding.source_location = item.get("source", "") or ""
                    except Exception:  # noqa: BLE001 - optional field
                        pass
                    if evidence_paths:
                        for path in evidence_paths:
                            finding.evidence.append(Evidence(
                                label=os.path.basename(path),
                                artifact=__import__("verity.evidence", fromlist=["Artifact"]).Artifact(
                                    name=os.path.basename(path), path=path, sha256="",
                                    bytes=os.path.getsize(path) if os.path.exists(path) else 0,
                                    kind="file"),
                            ))
                    self.ctx.add_finding(finding)
                    if kind not in confirmed:
                        confirmed.append(kind)
        return {"agent": self.name, "round": round_no, "plan": len(plan),
                "confirmed": confirmed, "attempts": len(plan),
                "verdicts": verdicts,
                "not_testable": verdicts.get("NOT_TESTABLE", 0),
                "session": self.ctx.http().summary() if self.ctx.session is not None else {}}
