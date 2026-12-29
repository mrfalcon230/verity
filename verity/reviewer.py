"""Role 5: the independent reviewer.

The reviewer never takes the defender's word. It looks at what changed, then
checks four things itself:

  1. the original attack fails now (a re-attack it runs itself)
  2. nothing that used to work is broken (regression sample of live routes)
  3. the patch touched only the target's own source files
  4. the patch did not just silence the symptom (diff review)
"""
from __future__ import annotations

import difflib
import os
from typing import Any

from . import exploits
from .verify import verify


def diff_summary(before: str, after: str) -> dict[str, Any]:
    added, removed = [], []
    for line in difflib.unified_diff(before.splitlines(), after.splitlines(), lineterm="", n=0):
        if line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:].strip())
        elif line.startswith("-") and not line.startswith("---"):
            removed.append(line[1:].strip())
    suspicious = [line for line in added
                  if any(word in line.lower() for word in
                         ("allowlist", "whitelist", "if ($request->ip", "blocked_payload",
                          "known_attack", "skip", "debug = false"))]
    return {"added": len(added), "removed": len(removed),
            "added_lines": added[:12], "removed_lines": removed[:12],
            "suspicious": suspicious[:5]}


def review(ctx: Any, kind: str, source_file: str, before: str, after: str,
           baseline_routes: list[str] | None = None) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    # 1) the reviewer runs the attack itself
    attempt_id = ctx.next_attempt_id()
    try:
        results = exploits.ATTACKS[kind](ctx, attempt_id)
        still_open = any(verify(kind, r, ctx.store)["verdict"] == "CONFIRMED" for r in results)
    except Exception as exc:  # noqa: BLE001
        still_open = None
        checks.append({"name": "re_attack_ran", "passed": False,
                       "detail": f"{type(exc).__name__}: {exc}"})
    checks.append({"name": "attack_no_longer_works", "passed": still_open is False,
                   "detail": "re-attack failed as required" if still_open is False
                   else "re-attack still succeeds" if still_open else "re-attack could not run"})

    # 2) regression: the app still answers where it used to
    broken = []
    for path in (baseline_routes or [])[:6]:
        from .httpc import request
        resp = request("GET", ctx.base_url + path, limiter=ctx.limiter, budget=ctx.budget)
        if resp.status >= 500 or resp.status == 0:
            broken.append(f"{path} -> {resp.status}")
    checks.append({"name": "no_regression_on_sampled_routes", "passed": not broken,
                   "detail": "no sampled route broke" if not broken else ", ".join(broken)})

    # 3) the patch stayed inside the target
    inside = os.path.abspath(source_file).startswith(os.path.abspath(ctx.project_dir or ""))
    checks.append({"name": "patch_inside_target", "passed": inside,
                   "detail": source_file})

    # 4) diff review: a fix, not a muzzle
    diff = diff_summary(before, after)
    checks.append({"name": "no_muzzling_edit", "passed": not diff["suspicious"],
                   "detail": f"{diff['added']} added / {diff['removed']} removed lines"
                             + (f"; suspicious: {diff['suspicious']}" if diff["suspicious"] else "")})

    verdict = "ACCEPTED" if all(c["passed"] for c in checks) else "REJECTED"
    record = {"kind": kind, "verdict": verdict, "checks": checks, "diff": diff,
              "reviewer_attempt": attempt_id}
    ctx.log_attempt({"attempt_id": attempt_id, "agent": "reviewer", "round": 0,
                     "kind": kind, "label": f"independent review of the {kind} patch",
                     "verdict": "REVIEW_ACCEPTED" if verdict == "ACCEPTED" else "REVIEW_REJECTED",
                     "checks": checks, "evidence": [], "at": __import__("time").time()})
    return record
