"""The duel: red attacks, blue patches, red attacks everything again.

The run only ends "clean" when a full red sweep - every vector, from
scratch - confirms nothing.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from typing import Any

from . import chains, quality, report, reviewer, runner, sandbox
from .context import RunContext, new_run_dir
from .evidence import Evidence, EvidenceStore, Finding
from .httpc import Budget, RateLimiter
from .red import RedAgent

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IGNORE = shutil.ignore_patterns("lab.db", "target.log", "__pycache__", "*.pyc",
                                "vendor", ".venv", "runs", "*.bak*")


def prepare_target(target_dir: str, run_dir: str) -> str:
    copy = os.path.join(run_dir, "target")
    shutil.copytree(target_dir, copy, ignore=IGNORE, dirs_exist_ok=True)
    vendor_src = os.path.join(target_dir, "vendor")
    if os.path.isdir(vendor_src):
        shutil.copytree(vendor_src, os.path.join(copy, "vendor"), dirs_exist_ok=True)
    return copy


def start_target(project_dir: str, port: int, log_path: str):
    return runner.start(project_dir, port, log_path)


def run_blackbox(base_url: str, run_dir: str, round_no: int) -> dict[str, Any]:
    out = os.path.join(run_dir, f"blackbox-round{round_no}.json")
    bb_dir = os.path.join(run_dir, f"blackbox-r{round_no}")
    env = {**os.environ, "PYTHONPATH": PROJECT_ROOT}
    cmd = [sys.executable, "-m", "verity.blackbox", "--base-url", base_url,
           "--run-dir", bb_dir, "--round", str(round_no), "--out", out]
    result = sandbox.run(cmd, cwd=PROJECT_ROOT, timeout=300, env=env)
    if not os.path.exists(out):
        return {"ok": False, "error": result["stderr"][-800:], "attempts": [], "findings": []}
    with open(out, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    data["ok"] = True
    return data


def merge_blackbox(ctx: RunContext, data: dict[str, Any]) -> None:
    for attempt in data.get("attempts", []):
        ctx.attempts.append(attempt)
    for item in data.get("findings", []):
        finding = Finding(
            fid=item.get("id", "BB"), title_ar=item["title_ar"], title_en=item["title_en"],
            kind=item["kind"], severity=item["severity"], location=item["location"],
            detail_ar=item["detail_ar"], detail_en=item["detail_en"],
            verdict=item["verdict"], checks=item.get("checks", []),
        )
        for ev in item.get("evidence", []):
            from .evidence import Artifact
            finding.evidence.append(Evidence(
                label=ev["label"], note=ev.get("note", ""),
                artifact=Artifact(name=ev["name"], path=ev["path"], sha256=ev["sha256"],
                                  bytes=ev["bytes"], kind=ev["kind"]),
            ))
        ctx.add_finding(finding)


def write_progress(run_dir: str, **fields: Any) -> None:
    path = os.path.join(run_dir, "progress.json")
    payload = {"updated_at": time.time(), **fields}
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)


def check_evidence_integrity(ctx: RunContext) -> dict[str, Any]:
    """No duplicate screenshots, no missing files: a picture is evidence only
    if it is unique and still on disk."""
    import hashlib

    seen: dict[str, str] = {}
    dropped: list[dict[str, str]] = []
    kept = 0
    for finding in ctx.findings.values():
        survivors = []
        for ev in finding.evidence:
            path = ev.artifact.path
            if ev.artifact.name.endswith(".png"):
                if not os.path.exists(path):
                    dropped.append({"file": ev.artifact.name, "reason": "missing on disk"})
                    continue
                with open(path, "rb") as handle:
                    digest = hashlib.sha256(handle.read()).hexdigest()
                if digest in seen:
                    dropped.append({"file": ev.artifact.name,
                                    "reason": f"duplicate of {os.path.basename(seen[digest])}"})
                    continue
                seen[digest] = path
                kept += 1
                ev.artifact.sha256 = digest
            survivors.append(ev)
        finding.evidence = survivors
    return {"unique_screenshots": kept, "dropped": dropped}


def run(target_dir: str, rounds: int = 3, lang: str = "ar", silent: bool = False,
        root: str = PROJECT_ROOT) -> dict[str, Any]:
    run_id, run_dir = new_run_dir(root, prefix="duel")
    project_dir = prepare_target(target_dir, run_dir)
    port = 0
    from .scope import free_port
    port = free_port()
    base_url = f"http://127.0.0.1:{port}"
    log_path = os.path.join(run_dir, "target.log")

    server, info = start_target(project_dir, port, log_path)
    if not server:
        return {"ok": False, "error": f"target failed to start: {info}"}

    ctx = RunContext(
        run_id=run_id, run_dir=run_dir, base_url=base_url,
        store=EvidenceStore(run_dir), project_dir=project_dir, server=server,
        canary_dir=os.path.join(run_dir, "canary"),
        limiter=RateLimiter(per_second=15.0, burst=30), budget=Budget(600),
    )
    os.makedirs(ctx.canary_dir, exist_ok=True)

    duel_log: dict[str, Any] = {
        "run_id": run_id, "target": target_dir, "base_url": base_url,
        "started_at": time.time(), "rounds": [], "lang": lang,
        "limits": {"scope": "loopback only", "max_requests": ctx.budget.max_requests,
                   "rate_per_second": ctx.limiter.per_second},
    }
    clean = False
    write_progress(run_dir, status="started", round=0, attempts=0, screenshots=0,
                   pid=os.getpid(), run_id=run_id, base_url=base_url)
    try:
        for round_no in range(1, rounds + 1):
            entry: dict[str, Any] = {"round": round_no, "red": [], "blue": None,
                                     "chains": [], "confirmed_after": []}
            write_progress(run_dir, status="red-whitebox", round=round_no,
                           attempts=len(ctx.attempts),
                           screenshots=len([a for a in ctx.attempts if a.get("screenshot")]),
                           pid=os.getpid(), run_id=run_id, base_url=base_url)
            white = RedAgent(ctx, "red-whitebox", source_access=True)
            white_plan = white.plan()
            entry["red"].append(white.sweep(round_no, white_plan))
            entry["white_plan"] = white_plan
            entry["static_candidates"] = len(white.static_candidates)
            entry["routes"] = len(white.routes)
            entry["advisories"] = white.discovered.get("advisories", {})

            write_progress(run_dir, status="red-blackbox", round=round_no,
                           attempts=len(ctx.attempts),
                           screenshots=len([a for a in ctx.attempts if a.get("screenshot")]),
                           pid=os.getpid(), run_id=run_id, base_url=base_url)
            black = run_blackbox(base_url, run_dir, round_no)
            if black.get("ok"):
                merge_blackbox(ctx, black)
                entry["red"].append({"agent": "red-blackbox", "round": round_no,
                                     "confirmed": black.get("summary", {}).get("confirmed", []),
                                     "discovery": black.get("discovery", {})})
            else:
                entry["red"].append({"agent": "red-blackbox", "round": round_no,
                                     "confirmed": [], "error": black.get("error", "")})

            if round_no == 1:
                for chain in chains.detect(ctx):
                    entry["chains"].append(chains.prove(ctx, chain))

            confirmed_now = [k for k, f in ctx.findings.items() if f.verdict == "CONFIRMED"]
            entry["confirmed_after_red"] = confirmed_now

            if not confirmed_now:
                clean = True
                entry["clean"] = True
                duel_log["rounds"].append(entry)
                break

            write_progress(run_dir, status="blue-patching", round=round_no,
                           attempts=len(ctx.attempts),
                           screenshots=len([a for a in ctx.attempts if a.get("screenshot")]),
                           pid=os.getpid(), run_id=run_id, base_url=base_url)
            from . import blue
            entry["blue"] = blue.patch_round(ctx, round_no)
            entry["chain_recheck"] = chains.recheck(ctx)
            reviews = []
            blue_record = entry.get("blue") or {}
            if blue_record.get("changed"):
                source_file = os.path.join(project_dir, blue_record.get("file", ""))
                for verification in blue_record.get("verification", []):
                    kind = verification.get("kind", "")
                    if kind not in reviewer.exploits.ATTACKS:
                        continue
                    reviews.append(reviewer.review(
                        ctx, kind, source_file,
                        blue_record.get("before_text", ""),
                        blue_record.get("after_text", ""),
                        baseline_routes=["/api/faq"]))
            entry["reviews"] = reviews
            still = [k for k, f in ctx.findings.items() if f.verdict == "CONFIRMED"]
            entry["still_exploitable"] = still
            duel_log["rounds"].append(entry)
            if not still:
                # blue closed everything: one more red sweep decides
                continue
            if round_no == rounds:
                break
    finally:
        if ctx.server is not None:
            ctx.server.stop()

    # final full sweep to decide the verdict
    final = {"round": "final", "red": [], "chains": []}
    server2, _ = start_target(project_dir, port, log_path)
    if server2:
        ctx.server = server2
        white = RedAgent(ctx, "red-whitebox", source_access=True)
        final["red"].append(white.sweep(99, white.plan()))
        black = run_blackbox(base_url, run_dir, 99)
        if black.get("ok"):
            merge_blackbox(ctx, black)
            final["red"].append({"agent": "red-blackbox", "round": 99,
                                 "confirmed": black.get("summary", {}).get("confirmed", [])})
        for chain in chains.detect(ctx):
            final["chains"].append(chains.prove(ctx, chain))
        final["chain_recheck"] = chains.recheck(ctx)
        ctx.server.stop()
    final_confirmed = [k for k, f in ctx.findings.items() if f.verdict == "CONFIRMED"]
    final["confirmed"] = final_confirmed
    # A clean verdict needs attempts that actually reached the app. Without
    # this guard, a run where every POST died at a form guard would report
    # "clean" while testing nothing.
    judged = [a for a in ctx.attempts if a.get("verdict") in ("CONFIRMED", "FAILED")]
    coverage = {
        "attempts": len(ctx.attempts),
        "judged": len(judged),
        "not_testable": len([a for a in ctx.attempts if a.get("verdict") == "NOT_TESTABLE"]),
        "error": len([a for a in ctx.attempts if a.get("verdict") == "ERROR"]),
        "csrf_blocked": len([a for a in ctx.attempts if a.get("status") == 419]),
        "session": ctx.session.summary() if ctx.session is not None else {},
    }
    coverage["clean_claim_valid"] = bool(judged)
    duel_log["coverage"] = coverage
    clean = not final_confirmed and bool(judged)
    duel_log["rounds"].append(final)
    duel_log["clean"] = clean
    duel_log["findings"] = {k: f.as_dict() for k, f in ctx.findings.items()}
    duel_log["attempts"] = ctx.attempts
    duel_log["advisories"] = ctx.advisories
    duel_log["evidence_index"] = ctx.store.index()

    # Quality and fragility: a separate report, never mixed with findings.
    try:
        route_payload = [{"uri": r["path"].lstrip("/"), "method": r["method"],
                          "action": ""} for r in (white.routes or [])]
        duel_log["quality"] = quality.build(project_dir, route_list=route_payload)
    except Exception as exc:  # noqa: BLE001
        duel_log["quality"] = {"error": f"{type(exc).__name__}: {exc}"}

    # Manager: was the work actually exhausted, or did we just stop?
    try:
        from . import hr as hr_mod
        from . import manager
        routes_for_manager = list(getattr(white, "routes", []) or [])
        duel_log["manager"] = manager.assess(
            ctx, routes_for_manager, rounds_done=len(duel_log["rounds"]) - 1,
            rounds_cap=rounds, last_round_new=len(final_confirmed))
        duel_log["hr"] = hr_mod.review(ctx.attempts)
    except Exception as exc:  # noqa: BLE001
        duel_log["manager"] = {"error": f"{type(exc).__name__}: {exc}"}
        duel_log["hr"] = {"error": f"{type(exc).__name__}: {exc}"}

    integrity = check_evidence_integrity(ctx)
    duel_log["integrity"] = integrity
    ctx.store.write_index()
    with open(os.path.join(run_dir, "duel.json"), "w", encoding="utf-8") as handle:
        json.dump(duel_log, handle, indent=2, ensure_ascii=False)

    write_progress(run_dir, status="done", clean=clean, attempts=len(ctx.attempts),
                   screenshots=len([a for a in ctx.attempts if a.get("screenshot")]),
                   findings=len(ctx.findings), pid=os.getpid(), run_id=run_id,
                   base_url=base_url)
    html_path = report.render(duel_log, run_dir, lang=lang)
    duel_log["report"] = html_path
    return {"ok": True, "run_dir": run_dir, "clean": clean, "report": html_path,
            "findings": len(ctx.findings), "attempts": len(ctx.attempts)}
