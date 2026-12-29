"""Role 1: the explorer.

Builds the map the rest of the team works from: routes with their methods,
the entities behind them, the relations between entities, and every place
that touches money, permissions or state. It never attacks anything.
"""
from __future__ import annotations

import os
import re
from typing import Any

from . import recon

MONEY = ("pay", "payment", "withdraw", "balance", "wallet", "price", "amount",
         "invoice", "refund", "coupon", "discount", "order", "checkout", "payout")
PERMISSION = ("admin", "role", "permission", "seller", "staff", "approve",
              "reject", "ban", "suspend", "verify", "login", "register", "password", "token")
STATE = ("status", "update", "delete", "create", "store", "approve", "cancel",
         "complete", "confirm", "ship", "deliver")

ENTITY_HINTS = {
    "php": re.compile(r"protected\s+\$table\s*=\s*['\"]([\w_]+)['\"]"),
    "migration": re.compile(r"Schema::create\(\s*['\"]([\w_]+)['\"]"),
    "sql": re.compile(r"CREATE TABLE\s+`?(\w+)`?", re.I),
}


def _controller_methods(project_dir: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for dirpath, dirnames, filenames in os.walk(project_dir):
        dirnames[:] = [d for d in dirnames if d not in ("vendor", "node_modules", ".git", "storage")]
        for name in filenames:
            if not name.endswith(".php"):
                continue
            path = os.path.join(dirpath, name)
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    text = handle.read(400_000)
            except OSError:
                continue
            if "class " not in text:
                continue
            out[os.path.relpath(path, project_dir)] = set(
                re.findall(r"public\s+function\s+(\w+)\s*\(", text))
    return out


def _entities(files: list[dict[str, Any]]) -> list[dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for entry in files:
        text = recon.read_text(entry["abs"], 200_000)
        if not text:
            continue
        for kind, pattern in ENTITY_HINTS.items():
            for match in pattern.finditer(text):
                name = match.group(1)
                found.setdefault(name, {"name": name, "source": entry["path"], "kind": kind})
    return sorted(found.values(), key=lambda item: item["name"])


def _relations(files: list[dict[str, Any]]) -> list[dict[str, str]]:
    rels: list[dict[str, str]] = []
    fk = re.compile(r"FOREIGN KEY\s*\(`?(\w+)`?\)\s*REFERENCES\s*`?(\w+)`?", re.I)
    for entry in files:
        if not entry["path"].endswith((".sql", ".php")):
            continue
        text = recon.read_text(entry["abs"], 400_000)
        for match in fk.finditer(text):
            rels.append({"from": entry["path"], "column": match.group(1), "to_table": match.group(2)})
    return rels


def build_map(project_dir: str) -> dict[str, Any]:
    files = recon.list_files(project_dir, max_files=1500)
    routes = recon.detect_routes(project_dir, files)
    entities = _entities(files)
    relations = _relations(files)
    controllers = _controller_methods(project_dir)

    sensitive: dict[str, list[dict[str, Any]]] = {"money": [], "permission": [], "state": []}
    for route in routes:
        path = route["path"].lower()
        if any(word in path for word in MONEY):
            sensitive["money"].append(route)
        if any(word in path for word in PERMISSION):
            sensitive["permission"].append(route)
        if any(word in path for word in STATE):
            sensitive["state"].append(route)

    return {
        "project": os.path.abspath(project_dir),
        "routes": routes,
        "route_count": len(routes),
        "methods": sorted({r["method"] for r in routes}),
        "entities": entities,
        "entity_count": len(entities),
        "relations": relations,
        "sensitive": {key: len(value) for key, value in sensitive.items()},
        "sensitive_routes": {key: [f"{r['method']} {r['path']}" for r in value[:40]]
                             for key, value in sensitive.items()},
        "controllers": {name: sorted(methods) for name, methods in controllers.items()},
    }


def dead_routes(route_list: list[dict[str, Any]], project_dir: str) -> list[dict[str, Any]]:
    """Routes pointing at a controller method that does not exist."""
    controllers = _controller_methods(project_dir)
    by_class: dict[str, set[str]] = {}
    for path, methods in controllers.items():
        by_class[os.path.splitext(os.path.basename(path))[0]] = methods

    dead: list[dict[str, Any]] = []
    for route in route_list:
        action = route.get("action") or route.get("uses") or ""
        if "Controller@" in action:
            controller, method = action.split("Controller@", 1)
            short = controller.split("\\")[-1] + "Controller"
            known = by_class.get(short)
            if known is not None and method not in known:
                dead.append({"uri": route.get("uri", ""), "method": route.get("method", ""),
                             "action": action,
                             "reason": f"{short}::{method} is not defined"})
    return dead
