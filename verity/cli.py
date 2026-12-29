"""Command line entry point."""
from __future__ import annotations

import argparse
import json
from typing import Any
import os
import sys
import time

from . import duel as duel_mod
from . import recon, sandbox, static
from .context import new_run_dir
from .evidence import EvidenceStore
from .httpc import Budget, RateLimiter
from .red import RedAgent
from .context import RunContext


def cmd_scan(args: argparse.Namespace) -> int:
    files = recon.list_files(args.project)
    scan = static.scan(args.project)
    deps = recon.parse_dependencies(args.project, files)
    routes = recon.detect_routes(args.project, files)
    secrets = recon.find_secrets(args.project, files) + recon.find_env_secrets(args.project, files)
    stack = recon.detect_stack(args.project, files)
    out = {
        "project": os.path.abspath(args.project),
        "stack": stack,
        "routes": routes,
        "dependencies": deps,
        "static_candidates": scan["candidates"],
        "secrets": secrets,
        "rules": scan["rules"],
        "files_scanned": scan["files_scanned"],
    }
    # Published advisories for the project's own dependencies: a Laravel app
    # without this is missing its biggest real-world attack surface.
    advisories: list[Any] = []
    if deps:
        try:
            from . import deps as deps_mod
            collected = deps_mod.collect(deps)
            advisories = collected.get("advisories", [])
        except Exception as exc:  # noqa: BLE001 - network/OSV must not kill the scan
            advisories = [{"error": f"{type(exc).__name__}: {exc}"}]
    out["advisories"] = advisories
    if args.json:
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        print(f"stack: {', '.join(stack['languages']) or 'unknown'}  files: {len(files)}  rules: {scan['rules']}")
        print(f"routes: {len(routes)}  deps: {len(deps)}  secrets: {len(secrets)}  advisories: {len(advisories)}")
        for cand in scan["candidates"]:
            print(f"  [{cand['severity']:8}] {cand['rule']:20} {cand['file']}:{cand['line']}")
        for adv in advisories[:10]:
            if not isinstance(adv, dict):
                print(f"  [advisory] {adv}")
                continue
            if adv.get("error"):
                print(f"  [adv-error] {adv['error']}")
                continue
            print(f"  [advisory] {str(adv.get('id', '')):26} {adv.get('package', '')} "
                  f"{adv.get('version', '')} -> fix {adv.get('fixed', '')}")
    return 0


LAYERS = {
    "delta": "before/after proof: tests + perf + hashes (from Verity V8)",
    "arena": "compare several runs of the same workload (from Verity V8)",
    "design": "design direction + palette check (from Verity V8 designkit)",
    "visualqa": "screenshot visual QA batch (from Verity V8)",
    "guard": "destructive-command guard rules (from Verity V8)",
    "performance": "perf sample comparison (from Verity V8)",
}


def cmd_layers(args: argparse.Namespace) -> int:
    """Run a non-security layer. Layers never change a finding's verdict."""
    import importlib
    if not args.layer:
        print("layers (they describe and measure; only the security core decides verdicts):")
        for name, desc in LAYERS.items():
            print(f"  {name:12} {desc}")
        print("  usage: python3 -m verity layers delta start ../app")
        return 0
    module_name = {"design": "designkit"}.get(args.layer, args.layer)
    module = importlib.import_module(f".layers.{module_name}", package="verity")
    return int(module.main(args.rest) or 0)



def cmd_aitrace(args: argparse.Namespace) -> int:
    """Point at the marks AI-written work leaves: pattern + file + line."""
    from . import aitrace
    result = aitrace.scan(args.path, limit=args.limit)
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    print(f"files scanned: {result['files_scanned']}  hits: {len(result['hits'])}")
    for name, count in sorted(result["counts"].items(), key=lambda kv: -kv[1]):
        print(f"  {name:18} {count}")
    for hit in result["hits"][:args.limit]:
        print(f"  {hit['file']}:{hit['line']}  [{hit['pattern']}]  {hit['text'][:90]}")
    print("note:", result["note"])
    return 0



def cmd_skills(args: argparse.Namespace) -> int:
    """List or search the vendored skills library."""
    root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "knowledge", "skills-library")
    index_path = os.path.join(root, "index.json")
    if not os.path.exists(index_path):
        print(json.dumps({"error": "skills library not found", "path": root}))
        return 1
    with open(index_path, "r", encoding="utf-8") as handle:
        index = json.load(handle)
    items = [s for s in index.get("skills", []) if s.get("vendored")]
    if args.section:
        items = [s for s in items if s.get("section") == args.section]
    if args.search:
        needle = args.search.lower()
        items = [s for s in items
                 if needle in (s.get("id", "") + " " + s.get("description", "")).lower()]
    if getattr(args, "json", False):
        print(json.dumps({"count": len(items), "skills": items,
                          "skipped_repos": index.get("skipped_repos", [])},
                         indent=2, ensure_ascii=False))
        return 0
    print(f"skills: {len(items)}  (library: {root})")
    for item in items:
        print(f"  [{item['section']:11}] {item['id']:34} {item['source_repo']:34} "
              f"{item['license'][:18]}")
    for skipped in index.get("skipped_repos", []):
        print(f"  [skipped  ] {skipped['repo']}: {skipped['reason']}")
    return 0



def cmd_duel(args: argparse.Namespace) -> int:
    if args.background:
        log_path = os.path.join(args.root, "runs", "duel-daemon.log")
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        pid = sandbox.daemonize(log_path)
        if pid:
            print(json.dumps({"background": True, "pid": pid, "log": log_path}))
            return 0
    started = time.time()
    result = duel_mod.run(args.target, rounds=args.rounds, lang=args.lang,
                          silent=args.silent, root=args.root)
    result["elapsed_seconds"] = round(time.time() - started, 1)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("ok") else 1


def cmd_blackbox(args: argparse.Namespace) -> int:
    from . import blackbox
    return blackbox.main(["--base-url", args.base_url, "--run-dir", args.run_dir,
                          "--round", str(args.round)])


def cmd_evidence(args: argparse.Namespace) -> int:
    """Print facts straight out of the run's files - never from memory."""
    import hashlib
    run = args.run_dir
    with open(os.path.join(run, "duel.json"), "r", encoding="utf-8") as handle:
        data = json.load(handle)
    for attempt in data.get("attempts", []):
        if args.attempt and attempt.get("attempt_id") != args.attempt:
            continue
        print(json.dumps({
            "attempt_id": attempt.get("attempt_id"),
            "agent": attempt.get("agent"),
            "kind": attempt.get("kind"),
            "verdict": attempt.get("verdict"),
            "screenshot": attempt.get("screenshot", ""),
            "evidence": attempt.get("evidence", []),
        }, ensure_ascii=False, indent=2))
        shot_path = attempt.get("screenshot") or ""
        if shot_path and os.path.exists(shot_path):
            with open(shot_path, "rb") as handle:
                print("screenshot_sha256:", hashlib.sha256(handle.read()).hexdigest())
        for path in attempt.get("evidence", []):
            if path.endswith("-rendered.html") and os.path.exists(path):
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    body = handle.read()
                for line in body.splitlines():
                    if "session " in line or "Signed in as" in line:
                        print("rendered:", line.strip()[:160])
    return 0


def cmd_patterns(args: argparse.Namespace) -> int:
    from . import patterns
    report = patterns.run(args.base_url, token=args.token,
                          out_path=args.out or os.path.join(args.run_dir or ".", "patterns.json"))
    print(json.dumps({"counts": report["counts"], "sources": len(report["methodology_sources"])}, indent=2))
    for row in report["results"]:
        print(f"  {row['label']:13} {row['pattern']:26} {row['target'][:55]} — {row['reason']}")
    return 0


def cmd_fuzz(args: argparse.Namespace) -> int:
    from .fuzzer import fuzz
    with open(args.routes, "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    routes = []
    for item in raw:
        uri = item.get("uri") or item.get("path") or ""
        if uri:
            routes.append({"method": item.get("method", "GET"), "uri": uri})
    report = fuzz(args.base_url, routes, token=args.token,
                  max_per_route=args.max_per_route, global_cap=args.cap,
                  out_path=args.out or os.path.join(args.run_dir or ".", "fuzz.json"))
    print(json.dumps({k: report[k] for k in
                      ("routes_tested", "attempts", "counts", "elapsed_s")}, indent=2))
    for hit in report["successes"][:10]:
        print(f"  SUCCESS {hit['method']} {hit['route']} [{hit['payload_kind']}] {hit['reason']}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from . import report
    path = os.path.join(args.run_dir, "duel.json")
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    out = report.render(data, args.run_dir, lang=args.lang)
    print(out)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verity",
        description="Verity V3 - autonomous local security duel (loopback only)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="static pass over a project (no target needed)")
    scan.add_argument("--project", required=True)
    scan.add_argument("--json", action="store_true")
    scan.set_defaults(func=cmd_scan)

    duel = sub.add_parser("duel", help="run the red/blue duel against a local target")
    duel.add_argument("--target", required=True, help="target project directory")
    duel.add_argument("--rounds", type=int, default=3)
    duel.add_argument("--lang", default="ar", choices=["ar", "en"])
    duel.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    duel.add_argument("--silent", action="store_true", help="no console output")
    duel.add_argument("--background", action="store_true", help="detach and return a pid")
    duel.set_defaults(func=cmd_duel)

    black = sub.add_parser("blackbox", help="run only the black-box attacker")
    black.add_argument("--base-url", required=True)
    black.add_argument("--run-dir", required=True)
    black.add_argument("--round", type=int, default=1)
    black.set_defaults(func=cmd_blackbox)

    pt = sub.add_parser("patterns", help="apply published-research patterns to a live target")
    pt.add_argument("--base-url", required=True)
    pt.add_argument("--token", default="")
    pt.add_argument("--run-dir", default="")
    pt.add_argument("--out", default="")
    pt.set_defaults(func=cmd_patterns)

    fz = sub.add_parser("fuzz", help="aggressive black-box pass over a running target")
    fz.add_argument("--base-url", required=True)
    fz.add_argument("--routes", required=True, help="JSON route list (artisan route:list --json)")
    fz.add_argument("--token", default="")
    fz.add_argument("--max-per-route", type=int, default=6)
    fz.add_argument("--cap", type=int, default=600)
    fz.add_argument("--run-dir", default="")
    fz.add_argument("--out", default="")
    fz.set_defaults(func=cmd_fuzz)

    ev = sub.add_parser("evidence", help="print evidence facts read from disk")
    ev.add_argument("--run-dir", required=True)
    ev.add_argument("--attempt", default="")
    ev.set_defaults(func=cmd_evidence)

    sk = sub.add_parser("skills", help="list or search the vendored skills library")
    sk.add_argument("--section", help="security | payment | build | performance | quality | design | review | planning | engineering")
    sk.add_argument("--search", help="substring match on id/description")
    sk.set_defaults(func=cmd_skills)

    lay = sub.add_parser("layers", help="non-security layers from Verity V8")
    lay.add_argument("layer", nargs="?", help="delta | arena | design | visualqa | guard | performance")
    lay.add_argument("rest", nargs=argparse.REMAINDER, help="arguments passed to the layer")
    lay.set_defaults(func=cmd_layers)

    at = sub.add_parser("aitrace", help="scan a file or project for AI-written marks (pattern + line)")
    at.add_argument("--path", required=True)
    at.add_argument("--limit", type=int, default=40)
    at.set_defaults(func=cmd_aitrace)

    rep = sub.add_parser("report", help="re-render the report for a finished run")
    rep.add_argument("--run-dir", required=True)
    rep.add_argument("--lang", default="ar", choices=["ar", "en"])
    rep.set_defaults(func=cmd_report)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
