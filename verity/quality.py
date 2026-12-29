"""Quality and fragility report - deliberately separate from vulnerabilities.

Nothing in this file is a security finding. It records the things a person
maintaining the code needs to know: routes wired to methods that do not
exist, inputs that crash the app, stale comments, dead files, weak config.
"""
from __future__ import annotations

import os
import re
from typing import Any

from . import recon

TODO = re.compile(r"(TODO|FIXME|HACK|XXX|deprecated|legacy|old code|remove me)", re.I)
CONFIG_FLAGS = [
    ("APP_DEBUG=true", re.compile(r"^APP_DEBUG\s*=\s*true", re.I | re.M),
     "debug mode on: stack traces and env values can reach users"),
    ("SESSION_DRIVER=file", re.compile(r"^SESSION_DRIVER\s*=\s*file", re.I | re.M),
     "sessions on local disk: does not scale and ties sessions to one host"),
    ("CORS *", re.compile(r"allowed_origins\s*=.*\*|Access-Control-Allow-Origin.*\*"),
     "wildcard CORS"),
    ("debug true in code", re.compile(r"['\"]debug['\"]\s*=>\s*true"), "debug flag in config"),
]


def stale_comments(project_dir: str, files: list[dict[str, Any]], limit: int = 60) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for entry in files:
        if entry["ext"] not in (".php", ".js", ".jsx", ".py", ".ts", ".tsx"):
            continue
        text = recon.read_text(entry["abs"], 200_000)
        for match in TODO.finditer(text):
            line = text[: match.start()].count("\n") + 1
            snippet = text[max(0, match.start() - 40): match.start() + 80].replace("\n", " ")
            hits.append({"file": entry["path"], "line": line, "snippet": snippet.strip()[:160]})
            if len(hits) >= limit:
                return hits
    return hits


def weak_config(project_dir: str, files: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for entry in files:
        name = os.path.basename(entry["path"])
        if not (name.startswith(".env") or name.endswith((".php", ".yml", ".yaml"))):
            continue
        text = recon.read_text(entry["abs"], 200_000)
        for label, pattern, why in CONFIG_FLAGS:
            if pattern.search(text):
                out.append({"file": entry["path"], "flag": label, "why": why})
    return out


def crashy_inputs(fuzz_report: dict[str, Any], limit: int = 30) -> list[dict[str, Any]]:
    """Inputs that produced a 5xx: fragility, not a vulnerability."""
    out: list[dict[str, Any]] = []
    for attempt in fuzz_report.get("errors", [])[:limit]:
        out.append({"route": attempt["route"], "method": attempt["method"],
                    "payload_kind": attempt["payload_kind"], "status": attempt["status"],
                    "reason": "server returned an error for this input"})
    return out


def dead_files(project_dir: str, files: list[dict[str, Any]], limit: int = 40) -> list[dict[str, Any]]:
    """Files nobody references by name anywhere else in the project."""
    names = {}
    for entry in files:
        base = os.path.splitext(os.path.basename(entry["path"]))[0]
        if len(base) < 5 or entry["ext"] not in (".php", ".js", ".jsx", ".py"):
            continue
        names.setdefault(base, []).append(entry)
    corpus = "\n".join(recon.read_text(e["abs"], 60_000) for e in files
                       if e["ext"] in (".php", ".js", ".jsx", ".py"))
    out: list[dict[str, Any]] = []
    for base, entries in names.items():
        if len(entries) != 1:
            continue
        if corpus.count(base) <= 1:
            out.append({"file": entries[0]["path"], "reason": "name appears only in the file itself"})
        if len(out) >= limit:
            break
    return out


def build(project_dir: str, route_list: list[dict[str, Any]] | None = None,
          fuzz_report: dict[str, Any] | None = None) -> dict[str, Any]:
    from .explorer import dead_routes

    files = recon.list_files(project_dir, max_files=1500)
    report = {
        "project": os.path.abspath(project_dir),
        "dead_routes": dead_routes(route_list or [], project_dir) if route_list else [],
        "crashy_inputs": crashy_inputs(fuzz_report or {}),
        "stale_comments": stale_comments(project_dir, files),
        "weak_config": weak_config(project_dir, files),
        "dead_files": dead_files(project_dir, files),
        "note": "quality and fragility only - not vulnerabilities",
    }
    report["counts"] = {key: len(value) for key, value in report.items()
                        if isinstance(value, list)}
    return report
