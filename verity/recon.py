"""Reconnaissance: what is this project, what does it depend on, where are
its entry points, and what does it accidentally expose."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import re
from typing import Any, Iterable

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist",
    "build", ".next", "vendor", ".mypy_cache", ".pytest_cache", "runs",
    "coverage", ".idea", ".vscode",
}
CODE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".php", ".rb", ".go", ".java"}

SECRET_PATTERNS = [
    ("secret_key", re.compile(r"""(?i)\b(SECRET_KEY|APP_SECRET|JWT_SECRET|SESSION_SECRET)\b\s*=\s*['"]([^'"]{6,})['"]""")),
    ("api_key", re.compile(r"""(?i)\b(API_KEY|APIKEY|OPENAI_API_KEY|STRIPE_KEY)\b\s*=\s*['"]([^'"]{6,})['"]""")),
    ("password", re.compile(r"""(?i)\b(DB_PASSWORD|DATABASE_URL|ADMIN_PASSWORD|SMTP_PASSWORD)\b\s*=\s*['"]([^'"]{4,})['"]""")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

ROUTE_PATTERNS = [
    # Laravel: Route::get('/path', ...) / Route::post(...) / Route::apiResource('x', ...)
    ("ANY", re.compile(r"""Route::(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]"""), 2),
    ("GET", re.compile(r"""Route::apiResource\(\s*['"]([^'"]+)['"]"""), 1),
    ("ANY", re.compile(r"""Route::match\(\s*\[[^\]]*\]\s*,\s*['"]([^'"]+)['"]"""), 1),
    # (method, pattern, method_group)
    ("ANY", re.compile(r"""@(?:app|bp|router)\.route\(\s*['"]([^'"]+)['"]"""), 1),
    ("ANY", re.compile(r"""@route\(\s*['"](\w+)['"]\s*,\s*['"]([^'"]+)['"]"""), 2),
    ("ANY", re.compile(r"""\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]"""), 2),
    ("GET", re.compile(r"""\bpath\s*==\s*['"](/[^'"]*)['"]"""), 1),
    ("GET", re.compile(r"""\bre\.match\(\s*r?['"]\^(/[^'"]*)['"]"""), 1),
]


def _walk(root: str, max_files: int = 800) -> Iterable[str]:
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git")]
        for name in sorted(filenames):
            if count >= max_files:
                return
            yield os.path.join(dirpath, name)
            count += 1


def list_files(root: str, max_files: int = 800) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for path in _walk(root, max_files):
        try:
            size = os.path.getsize(path)
        except OSError:
            continue
        out.append({
            "path": os.path.relpath(path, root),
            "abs": path,
            "ext": os.path.splitext(path)[1].lower(),
            "bytes": size,
            "code": os.path.splitext(path)[1].lower() in CODE_EXT,
        })
    return out


def read_text(path: str, limit: int = 200_000) -> str:
    try:
        with open(path, "rb") as handle:
            return handle.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def code_files(root: str, files: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [f for f in files if f["code"] and f["bytes"] < 400_000]


def parse_dependencies(root: str, files: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return pinned dependencies. Versions matter: an unpinned dependency
    cannot be matched against a published advisory, and we say so."""
    deps: list[dict[str, Any]] = []
    for entry in files:
        name = os.path.basename(entry["path"]).lower()
        full = entry["abs"]
        if name in ("requirements.txt", "requirements-dev.txt"):
            for line in read_text(full).splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                match = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:==|===)\s*([A-Za-z0-9_.\-+]+)", line)
                if match:
                    deps.append({
                        "ecosystem": "PyPI", "name": match.group(1).lower(),
                        "version": match.group(2), "file": entry["path"], "pinned": True,
                    })
                else:
                    pkg = re.match(r"^([A-Za-z0-9_.\-]+)", line)
                    if pkg:
                        deps.append({
                            "ecosystem": "PyPI", "name": pkg.group(1).lower(),
                            "version": "", "file": entry["path"], "pinned": False,
                        })
        elif name == "package.json" and "node_modules" not in full:
            try:
                data = json.loads(read_text(full) or "{}")
            except json.JSONDecodeError:
                continue
            for section in ("dependencies", "devDependencies"):
                for pkg, spec in (data.get(section) or {}).items():
                    version = str(spec).lstrip("^~=>= ")
                    pinned = bool(re.match(r"^\d+\.\d+\.\d+", version))
                    deps.append({
                        "ecosystem": "npm", "name": pkg,
                        "version": version if pinned else "",
                        "file": entry["path"], "pinned": pinned,
                    })
        elif name == "composer.lock":
            # composer.lock pins exact versions, which is what an OSV lookup
            # needs. Reading only composer.json left Laravel projects at "deps: 0".
            try:
                # read_text() caps at ~200KB and composer.lock is bigger; a
                # truncated lock file is invalid JSON, which is why this
                # silently returned zero dependencies.
                with open(full, "r", encoding="utf-8", errors="replace") as handle:
                    data = json.load(handle)
            except (OSError, json.JSONDecodeError):
                continue
            for section in ("packages", "packages-dev"):
                for pkg in data.get(section) or []:
                    version = str(pkg.get("version") or "").lstrip("v")
                    if not pkg.get("name"):
                        continue
                    pinned = bool(re.match(r"^\d+\.\d+", version))
                    deps.append({
                        "ecosystem": "Packagist", "name": str(pkg["name"]),
                        "version": version if pinned else "",
                        "file": entry["path"], "pinned": pinned,
                        "dev": section == "packages-dev",
                    })
    return deps


JS_ROUTE_PATTERNS = [
    (re.compile(r"""\bp\s*===\s*['"](/[^'"]*)['"][^\n]{0,60}?req\.method\s*===\s*['"](\w+)['"]"""), "path_method"),
    (re.compile(r"""\.match\(/(.+?)/\)"""), "match_literal"),
    (re.compile(r"""\bp\s*===\s*['"](/[^'"]*)['"]"""), "path"),
]


def detect_js_routes(text: str, rel_path: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for pattern, kind in JS_ROUTE_PATTERNS:
        for match in pattern.finditer(text):
            if kind == "path_method":
                path, method = match.group(1), match.group(2).upper()
            elif kind == "match_literal":
                raw = match.group(1).replace("\\/", "/").strip("^$")
                path = re.sub(r"\(\\d\+\)|\(\[0-9\]\+\)", "<id>", raw)
                method = "GET"
            else:
                path, method = match.group(1), "GET"
            if not path.startswith("/") or "\\" in path:
                continue
            key = (method, path)
            if key in seen:
                continue
            seen.add(key)
            line = text[: match.start()].count("\n") + 1
            out.append({"method": method, "path": path, "file": rel_path, "line": line})
    return out


def laravel_routes(root: str) -> list[dict[str, Any]]:
    """Ask Laravel itself for its routes.

    Static parsing of routes/web.php misses the real table (groups, prefixes,
    resource routes). On a Laravel target the framework's own answer is the
    source of truth; without it the attack plan saw only 5 vectors on a
    54-route shop.
    """
    artisan = os.path.join(root, "artisan")
    if not os.path.exists(artisan):
        return []
    php = shutil.which("php") or "php"
    try:
        done = subprocess.run([php, "artisan", "route:list", "--json"], cwd=root,
                              capture_output=True, text=True, timeout=45)
    except (OSError, subprocess.SubprocessError):
        return []
    if done.returncode != 0 or not done.stdout.strip().startswith("["):
        return []
    try:
        data = json.loads(done.stdout)
    except json.JSONDecodeError:
        return []
    routes: list[dict[str, Any]] = []
    for item in data:
        uri = str(item.get("uri", "")).lstrip("/")
        method = str(item.get("method", "GET")).split("|")[0]
        routes.append({"method": method, "path": "/" + uri if uri else "/",
                       "file": "routes (artisan)", "line": 0,
                       "middleware": item.get("middleware") or [],
                       "action": item.get("action", "")})
    return routes


def detect_routes(root: str, files: list[dict[str, Any]]) -> list[dict[str, Any]]:
    routes: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for route in laravel_routes(root):
        key = (route["method"], route["path"])
        if key not in seen:
            seen.add(key)
            routes.append(route)
    for entry in code_files(root, files):
        if entry["ext"] in (".js", ".mjs", ".cjs", ".ts"):
            for route in detect_js_routes(read_text(entry["abs"]), entry["path"]):
                key = (route["method"], route["path"])
                if key not in seen:
                    seen.add(key)
                    routes.append(route)
            continue
        text = read_text(entry["abs"])
        if not text:
            continue
        for default_method, pattern, group in ROUTE_PATTERNS:
            for match in pattern.finditer(text):
                if group == 2 and pattern.groups == 2:
                    first = match.group(1)
                    method = first.upper() if first.upper() in ("GET", "POST", "PUT", "PATCH", "DELETE") else default_method
                    path = match.group(2)
                else:
                    method = default_method
                    path = match.group(1)
                if not path.startswith("/"):
                    continue
                key = (method, path)
                if key in seen:
                    continue
                seen.add(key)
                line = text[: match.start()].count("\n") + 1
                routes.append({"method": method, "path": path,
                               "file": entry["path"], "line": line})
    return routes


def find_secrets(root: str, files: list[dict[str, Any]]) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for entry in code_files(root, files) + [f for f in files if f["ext"] in (".env", ".ini", ".cfg", ".yaml", ".yml")]:
        text = read_text(entry["abs"])
        if not text:
            continue
        for kind, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                preview = match.group(0)
                if kind != "private_key" and match.lastindex and match.lastindex >= 2:
                    secret = match.group(2)
                    preview = preview.replace(secret, secret[:3] + "*" * max(1, len(secret) - 3))
                hits.append({
                    "kind": kind,
                    "file": entry["path"],
                    "line": text[: match.start()].count("\n") + 1,
                    "preview": preview[:160],
                })
    return hits


ENV_SECRET_NAME = re.compile(r"(SECRET|PASSWORD|PASS|KEY|TOKEN|PRIVATE)", re.I)

# Example files ship placeholders on purpose. Counting them as secrets made a
# stock Laravel .env.example report three "secrets" (REDIS_PASSWORD=null,
# MAIL_PASSWORD=null, PAYMENT_WEBHOOK_SECRET=...) on a public repo.
ENV_EXAMPLE_SUFFIXES = (".example", ".sample", ".dist", ".template", ".tmpl")

ENV_PLACEHOLDERS = {
    "null", "none", "nil", "false", "true", "changeme", "change-me", "change_me",
    "todo", "tbd", "secret", "password", "pass", "your-key", "your-key-here",
    "xxx", "xxxx", "***", "0", "-",
}


def is_placeholder_value(value: str) -> bool:
    """True when an env value is empty or an obvious stand-in, not a secret."""
    v = value.strip().strip('"').strip("'").strip().lower()
    if not v:
        return True
    if v in ENV_PLACEHOLDERS:
        return True
    if v.startswith(("<", "${", "{{", "%(", "your_", "your-", "xxx", "***")):
        return True
    return set(v) <= set("*x0-_. ")


def find_env_secrets(root: str, files: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Report that a secret exists and where it lives. Never the value."""
    hits: list[dict[str, Any]] = []
    for entry in files:
        name = os.path.basename(entry["path"])
        if name.lower().endswith(ENV_EXAMPLE_SUFFIXES):
            continue
        if not (name.startswith(".env") or entry["ext"] in (".ini", ".cfg")):
            continue
        text = read_text(entry["abs"])
        for line_no, line in enumerate(text.splitlines(), start=1):
            if "=" not in line or line.strip().startswith("#"):
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip().strip('"').strip("'")
            if not value or not ENV_SECRET_NAME.search(key):
                continue
            if is_placeholder_value(value):
                continue
            if key.upper() in ("APP_ENV", "LOG_CHANNEL", "CACHE_DRIVER", "QUEUE_CONNECTION"):
                continue
            hits.append({"kind": "env_secret", "file": entry["path"], "line": line_no,
                         "name": key, "preview": f"{key}=<redacted:{len(value)} chars>"})
    return hits


def detect_stack(root: str, files: list[dict[str, Any]]) -> dict[str, Any]:
    names = {os.path.basename(f["path"]).lower() for f in files}
    exts = {f["ext"] for f in files}
    stack: list[str] = []
    if "requirements.txt" in names or ".py" in exts:
        stack.append("python")
    if "package.json" in names:
        stack.append("node")
    if "composer.json" in names:
        stack.append("php")
    if "go.mod" in names:
        stack.append("go")
    if "Gemfile" in names:
        stack.append("ruby")
    entry = ""
    for candidate in ("app.py", "main.py", "server.py", "index.js", "server.js", "app.js"):
        if candidate in names:
            entry = candidate
            break
    return {"languages": stack, "entry": entry, "file_count": len(files)}


def crawl_page(html: str, base_url: str) -> dict[str, list[str]]:
    """Extract links, scripts and forms from a page (used by the black-box agent)."""
    from urllib.parse import urljoin

    links = [urljoin(base_url, h) for h in re.findall(r"""href=["']([^"'#]+)""", html)]
    scripts = [urljoin(base_url, s) for s in re.findall(r"""src=["']([^"']+\.js[^"']*)""", html)]
    actions = [urljoin(base_url, a) for a in re.findall(r"""action=["']([^"']+)["']""", html)]
    inputs = re.findall(r"""<input[^>]+name=["']([^"']+)["']""", html)
    endpoints = sorted(set(
        re.findall(r"""["'](/api/[A-Za-z0-9_\-/{}.:]+)["']""", html)
        + re.findall(r"""fetch\(\s*["']([^"']+)["']""", html)
    ))
    return {"links": sorted(set(links)), "scripts": sorted(set(scripts)),
            "actions": sorted(set(actions)), "inputs": sorted(set(inputs)),
            "endpoints": endpoints}
