"""Black-box attacker: a separate process that only knows a URL.

It never receives the source path, has no filesystem access to the target,
and starts from nothing but the address - like an attacker who found the
site. Everything it learns, it learns over HTTP.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from typing import Any
from urllib.parse import urlsplit

from . import recon
from .context import RunContext
from .evidence import EvidenceStore
from .httpc import Budget, RateLimiter, request
from .red import RedAgent, ROUTE_HINTS, route_path


def _get(base: str, path: str, limiter: RateLimiter, budget: Budget):
    return request("GET", base + path, limiter=limiter, budget=budget)


def discover(base_url: str, limiter: RateLimiter, budget: Budget) -> dict[str, Any]:
    """Crawl from the root. No assumptions about the stack or the layout."""
    paths: set[str] = {"/"}
    notes: list[str] = []
    home = _get(base_url, "/", limiter, budget)
    if home.status in (301, 302, 303, 307, 308):
        location = home.header("location") or ""
        notes.append(f"root redirected to {location}")
        if location:
            home = _get(base_url, urlsplit(location).path or "/", limiter, budget)
    if home.status != 200:
        return {"paths": [], "notes": notes + [f"root returned {home.status}"]}
    page = recon.crawl_page(home.text, base_url)
    for link in page["links"]:
        parts = urlsplit(link)
        if parts.netloc and parts.netloc != urlsplit(base_url).netloc:
            continue
        if parts.path:
            paths.add(parts.path)
    for script in page["scripts"]:
        parts = urlsplit(script)
        script_resp = _get(base_url, parts.path + (f"?{parts.query}" if parts.query else ""),
                           limiter, budget)
        if script_resp.status == 200:
            for endpoint in recon.crawl_page(script_resp.text, base_url)["endpoints"]:
                paths.add(urlsplit(endpoint).path)
            notes.append(f"read {parts.path} ({len(script_resp.text)} bytes)")
    robots = _get(base_url, "/robots.txt", limiter, budget)
    if robots.status == 200:
        for line in robots.text.splitlines():
            if line.lower().startswith("disallow:"):
                value = line.split(":", 1)[1].strip()
                if value.startswith("/"):
                    paths.add(value.rstrip("/") or "/")
        notes.append("robots.txt disclosed hidden paths")
    api = _get(base_url, "/api", limiter, budget)
    if api.status == 200:
        try:
            data = json.loads(api.text)
        except json.JSONDecodeError:
            data = {}
        for entry in data.get("endpoints") or []:
            match = re.match(r"\s*(?:GET|POST|PUT|PATCH|DELETE)?\s*(/\S+)", str(entry))
            if match:
                token = match.group(1).split("?")[0]
                token = re.sub(r"/<[^>]*>", "", token)
                if token.startswith("/"):
                    paths.add(token.rstrip("/") or "/")
        notes.append("api index listed endpoints")
    return {"paths": sorted(p for p in paths if not p.startswith("/static")), "notes": notes}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="verity-blackbox")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--round", type=int, default=1)
    parser.add_argument("--out", default="")
    args = parser.parse_args(argv)

    os.makedirs(args.run_dir, exist_ok=True)
    store = EvidenceStore(args.run_dir)
    ctx = RunContext(
        run_id=os.path.basename(args.run_dir.rstrip("/")),
        run_dir=args.run_dir, base_url=args.base_url, store=store,
        project_dir=None, canary_dir=os.path.join(args.run_dir, "canary"),
        limiter=RateLimiter(per_second=10.0, burst=20), budget=Budget(200),
    )
    os.makedirs(ctx.canary_dir, exist_ok=True)

    found = discover(args.base_url, ctx.limiter, ctx.budget)
    agent = RedAgent(ctx, "red-blackbox", source_access=False)
    agent.discovered["paths"] = found["paths"]
    agent.routes = [{"method": "GET", "path": path, "file": "", "line": 0}
                    for path in found["paths"]]

    # map what was discovered to attack families
    plan = []
    for kind, (needles, _) in ROUTE_HINTS.items():
        path = route_path(agent.routes, needles) if agent.routes else None
        if path:
            plan.append({"kind": kind, "kwargs": {"path": path}, "route": path})

    summary = agent.sweep(args.round, plan=plan)

    payload = {
        "agent": "red-blackbox",
        "round": args.round,
        "base_url": args.base_url,
        "discovery": found,
        "plan": plan,
        "summary": summary,
        "attempts": [a for a in ctx.attempts],
        "findings": [f.as_dict() for f in ctx.findings.values()],
    }
    out = args.out or os.path.join(args.run_dir, "results.json")
    with open(out, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
    print(json.dumps({"ok": True, "out": out, "confirmed": summary["confirmed"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
